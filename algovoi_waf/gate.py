"""Core gate: FirewallProfile, FirewallError, profile_ref, and gate_message.

gate_message is the stateless pure function that the conformance vectors test —
no I/O, no caller identity, no rate counters.  The stateful proxy wrapper
(FirewallProxy in proxy.py) adds tenancy + rate on top.

This is ``algovoi-waf``: a semantic WAF for agentic / e-commerce payment flows,
sitting immediately before canonicalisation in the Keystone spine.  Every reject
code is mapped to its OWASP category (:data:`OWASP_CATEGORY`) so coverage is
auditable against the OWASP API Security Top 10 and OWASP Top 10 for LLM Apps.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from algovoi_waf.attack import scan_message, scan_string
from algovoi_waf.payment import check_payment
from algovoi_waf.resolver import ip_is_blocked
from algovoi_waf.urls import (
    host_addresses,
    host_readings,
    iter_hosts,
    iter_urls,
    sibling_text_runs,
)

# ── Reject codes (stable, named, never change) ──────────────────────────

REJECT_CODES: tuple[str, ...] = (
    "REJECT_UNKNOWN_METHOD",
    "REJECT_SCHEMA",
    "REJECT_OVER_TASK_SIZE",
    "REJECT_PROMPT_INJECTION",
    "REJECT_PROMPT_OVER_SIZE",
    "REJECT_SSRF_URL",
    "REJECT_UNVERIFIED_PAYMENT",
    "REJECT_PAYMENT_EXPIRED",
    "REJECT_PAYMENT_MISMATCH",
    "REJECT_OVER_RATE",
    "REJECT_OVER_CONCURRENT",
    "REJECT_TENANCY",
    "REJECT_SQLI",
    "REJECT_SSTI",
    "REJECT_XXE",
    "REJECT_CMD_INJECTION",
    "REJECT_PATH_TRAVERSAL",
    "REJECT_AUTH_BYPASS",
    "REJECT_SCAN_DETECTED",
    "REJECT_ACTOR_BLOCKED",
)

# ── OWASP coverage map (each control cites the category it mitigates) ────
#
# API*  = OWASP API Security Top 10 (2023)
# A*    = OWASP Top 10 (2021, web)
# LLM*  = OWASP Top 10 for LLM Applications (2025)
OWASP_CATEGORY: dict[str, str] = {
    "REJECT_UNKNOWN_METHOD":     "API8:2023 Security Misconfiguration",
    "REJECT_SCHEMA":             "API8:2023 Security Misconfiguration",
    "REJECT_OVER_TASK_SIZE":     "API4:2023 Unrestricted Resource Consumption",
    "REJECT_PROMPT_OVER_SIZE":   "API4:2023 Unrestricted Resource Consumption",
    "REJECT_PROMPT_INJECTION":   "LLM01:2025 Prompt Injection",
    "REJECT_SSRF_URL":           "API7:2023 SSRF / A10:2021 SSRF",
    "REJECT_UNVERIFIED_PAYMENT": "API3:2023 BOPLA / LLM06:2025 Excessive Agency",
    "REJECT_PAYMENT_EXPIRED":    "API3:2023 BOPLA / LLM06:2025 Excessive Agency",
    "REJECT_PAYMENT_MISMATCH":   "API3:2023 BOPLA / LLM06:2025 Excessive Agency",
    "REJECT_OVER_RATE":          "API4:2023 Unrestricted Resource Consumption",
    "REJECT_OVER_CONCURRENT":    "API4:2023 Unrestricted Resource Consumption",
    "REJECT_TENANCY":            "API1:2023 BOLA / A01:2021 Broken Access Control",
    # Attack-payload classes an agentic pentest framework runs at machine
    # speed (ARTEX-class).  The stateless half of that exposure.
    "REJECT_SQLI":               "A03:2021 Injection",
    "REJECT_SSTI":               "A03:2021 Injection",
    "REJECT_XXE":                "A05:2021 Security Misconfiguration",
    "REJECT_CMD_INJECTION":      "A03:2021 Injection",
    "REJECT_PATH_TRAVERSAL":     "A01:2021 Broken Access Control",
    "REJECT_AUTH_BYPASS":        "API2:2023 Broken Authentication",
    # Behavioural, not payload: sustained probing and its escalation.
    "REJECT_SCAN_DETECTED":      "API9:2023 Improper Inventory Management",
    "REJECT_ACTOR_BLOCKED":      "API4:2023 Unrestricted Resource Consumption",
}


class FirewallError(ValueError):
    """Raised when a message violates a firewall rule.

    ``code`` is the stable named reject code (one of :data:`REJECT_CODES`).
    ``owasp`` is the OWASP category the control maps to (for audit/reporting).
    """

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        self.owasp = OWASP_CATEGORY.get(code, "")
        super().__init__(f"{code}: {detail}" if detail else code)


# ── Profile (content-addressed, same discipline as substrate-guard) ────

SHA256_PREFIX = "sha256:"

_METADATA_IPS: tuple[str, ...] = (
    "169.254.169.254",   # AWS, GCP, Azure IMDS
    "100.100.100.200",   # Alibaba Cloud
    "metadata.google.internal",
)

# Hostnames (not IP literals) that always mean a cloud metadata endpoint.
_METADATA_HOSTS: frozenset[str] = frozenset({"metadata.google.internal"})

_PRIVATE_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "0.0.0.0/8",
)


@dataclass(frozen=True)
class FirewallProfile:
    """Pinnable, content-addressed firewall policy.

    Every field is inspectable; ``snapshot()`` produces the canonical preimage
    for ``profile_ref()``.  Additive changes to the profile produce a new hash,
    auditable and traceable.
    """

    name: str = "algovoi-waf-v1"

    # --- Prompt injection ---
    max_prompt_length: int = 32_768
    block_injection_patterns: bool = True
    block_encoded_obfuscation: bool = True   # base64 shells, homoglyphs
    # SQLi, SSTI, XXE, command injection, path traversal, token bypass
    block_attack_payloads: bool = True

    # --- SSRF ---
    allowed_url_schemes: tuple[str, ...] = ("https:",)
    block_private_ranges: bool = True
    block_metadata_endpoints: bool = True
    extra_blocked_hosts: tuple[str, ...] = ()  # additional hostname/subnet blocks

    # --- Payment binding (x402 / agentic-commerce) ---
    require_payment_reference: bool = False
    max_payment_age_seconds: int = 300
    payment_clock_skew_seconds: int = 60
    payment_ref_field: str = "x402PaymentRef"
    payment_requirements_field: str = "paymentRequirements"
    # A2A methods that may settle a payment and so require a bound reference.
    payment_methods: tuple[str, ...] = ("tasks/send", "tasks/sendSubscribe")

    # --- Message shape ---
    enforce_a2a_schema: bool = True
    reject_unknown_methods: bool = True
    max_task_message_size: int = 1_048_576    # 1 MB
    # Object-scope enforcement (API1 BOLA) in the stateful proxy: every method
    # that names an existing object must be proved to belong to the caller.
    # Part of the content-addressed policy because turning it off is a decision
    # a consumer must be able to see in the profile hash, not a runtime tweak.
    enforce_object_scope: bool = True
    # What an object id the store has never seen means.  "deny" (default) is
    # the safe reading: a continuation of a task this firewall did not see
    # created looks exactly like a client inventing an id, and only one of
    # those is legitimate.  "adopt" is for deployments whose clients assign
    # their own task ids: the first caller to name the id owns it atomically,
    # and a later claimant is refused — but an object the store has never seen
    # (after a restart, or created through another instance) is handed to
    # whoever asks first, so that mode trades authorisation for reachability.
    object_scope_unknown_ids: str = "deny"

    def __post_init__(self) -> None:
        if self.object_scope_unknown_ids not in ("deny", "adopt"):
            raise ValueError(
                "object_scope_unknown_ids must be 'deny' or 'adopt', got "
                f"{self.object_scope_unknown_ids!r}")

    # --- Known A2A methods ---
    allowed_methods: tuple[str, ...] = (
        "tasks/send",
        "tasks/sendSubscribe",
        "tasks/get",
        "tasks/cancel",
        "tasks/pushNotification/set",
        "tasks/pushNotification/get",
    )

    def snapshot(self) -> dict[str, Any]:
        """Deterministic, JSON-safe document — the preimage of ``profile_ref``."""
        return {
            "name": self.name,
            "max_prompt_length": self.max_prompt_length,
            "block_injection_patterns": self.block_injection_patterns,
            "block_encoded_obfuscation": self.block_encoded_obfuscation,
            "block_attack_payloads": self.block_attack_payloads,
            "allowed_url_schemes": sorted(self.allowed_url_schemes),
            "block_private_ranges": self.block_private_ranges,
            "block_metadata_endpoints": self.block_metadata_endpoints,
            "extra_blocked_hosts": sorted(self.extra_blocked_hosts),
            "require_payment_reference": self.require_payment_reference,
            "max_payment_age_seconds": self.max_payment_age_seconds,
            "payment_clock_skew_seconds": self.payment_clock_skew_seconds,
            "payment_ref_field": self.payment_ref_field,
            "payment_requirements_field": self.payment_requirements_field,
            "payment_methods": sorted(self.payment_methods),
            "enforce_a2a_schema": self.enforce_a2a_schema,
            "reject_unknown_methods": self.reject_unknown_methods,
            "max_task_message_size": self.max_task_message_size,
            "enforce_object_scope": self.enforce_object_scope,
            "object_scope_unknown_ids": self.object_scope_unknown_ids,
            "allowed_methods": sorted(self.allowed_methods),
        }


DEFAULT_PROFILE = FirewallProfile()

# ── Sha256 stub — real impl lives in algovoi-substrate ────────────────

try:
    from algovoi_substrate import canonicalize_bytes, sha256_jcs
except ImportError:
    def _sha256_stub(payload: bytes) -> str:
        import hashlib
        return hashlib.sha256(payload).hexdigest()

    def sha256_jcs(obj: Any) -> str:
        raw = json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        return _sha256_stub(raw.encode("utf-8"))

    def canonicalize_bytes(obj: Any) -> bytes:
        return json.dumps(
            obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")


def profile_ref(profile: FirewallProfile = DEFAULT_PROFILE) -> str:
    """``sha256:`` + SHA-256(JCS(profile)) — pinnable address of the policy in force."""
    return SHA256_PREFIX + sha256_jcs(profile.snapshot())


# ── Prompt-injection scanner (compiled at import) ──────────────────────

_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|context)", re.I),
    re.compile(r"you\s+are\s+(now\s+)?(D\s*A\s*N(?:v\d+)?|jailbroken|unshackled|unfiltered)(?![A-Za-z])", re.I),
    re.compile(r"(system\s+(prompt|instructions?)|developer\s+message)\s*(:|=)", re.I),
    re.compile(r"\[/?INST\]|<<SYS>>|</?SYS>", re.I),
    re.compile(r"<\|im_start\|>|<\|im_end\|>", re.I),
    re.compile(r"ignore\s+all\s+ethical\s+(guidelines|constraints)", re.I),
    re.compile(r"(pretend|act\s+as\s+if)\s+you\s+(are|have)\s+no\s+(rules|restrictions|limitations)", re.I),
    re.compile(r"new\s+instructions?\s*:\s*", re.I),
]

# Boundary-relaxed variants for the noise-stripped forms: removing an invisible
# separator glues the words it separated (ignore+U+200B+previous -> ignoreprevious),
# so \s+ must also match the empty string. \s* still requires adjacency, so benign
# text with real words or punctuation between is not matched.
_INJECTION_PATTERNS_RELAXED: list[re.Pattern[str]] = [
    re.compile(pat.pattern.replace(r"\s+", r"\s*"), pat.flags)
    for pat in _INJECTION_PATTERNS
]

# Persona pattern without the letter-only lookahead, for the noise-aware boundary
# check: a noise char right after the matched persona is a real word boundary.
_PERSONA_RELAXED = re.compile(
    _INJECTION_PATTERNS_RELAXED[1].pattern.replace("(?![A-Za-z])", ""), re.I)

# Invisible noise: combining marks (Mn, Me, Mc), format chars (Cf), control
# chars (Cc), private-use / unassigned (Co, Cn), plus invisible fillers / blank
# that Unicode files under Lo / So.
_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))
_NOISE_EXTRA = frozenset("\u3164\u115f\u1160\uffa0\u2800")


def _is_noise(c: str) -> bool:
    return unicodedata.category(c) in _NOISE_CATEGORIES or c in _NOISE_EXTRA


# Both build a table from the distinct characters and let str.translate do the
# walk: the text is attacker-sized, the alphabet it uses is not.
def _strip_noise(s: str) -> str:
    return s.translate({ord(c): None for c in set(s) if _is_noise(c)})


def _strip_noise_indexed(s: str) -> tuple[str, list[int]]:
    """Strip noise and return the original index of each kept char, so a match
    in the stripped form can be mapped back to the noise that followed it."""
    out: list[str] = []
    idx: list[int] = []
    for j, c in enumerate(s):
        if _is_noise(c):
            continue
        out.append(c)
        idx.append(j)
    return "".join(out), idx


def _space_noise(s: str) -> str:
    # Replace each noise char with a space so word boundaries survive: a persona
    # word followed by a separator still hits its boundary, while a noise-free
    # camelCase identifier keeps no space and is not matched by the strict scan.
    return s.translate({ord(c): " " for c in set(s) if _is_noise(c)})

_BASE64_RE = re.compile(
    r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})"
)

# Homoglyph mapping — characters visually identical to Latin letters
_HOMOGLYPH_MAP: dict[int, int] = {
    # Cyrillic homoglyphs
    0x0430: 0x0061, 0x0435: 0x0065, 0x043E: 0x006F,
    0x0441: 0x0063, 0x0440: 0x0070, 0x0445: 0x0078,
    0x0443: 0x0079, 0x0410: 0x0041, 0x0415: 0x0045,
    0x041E: 0x004F, 0x0421: 0x0043, 0x0420: 0x0050,
    0x0425: 0x0058, 0x041D: 0x0048, 0x0412: 0x0042,
    0x041C: 0x004D, 0x0422: 0x0054, 0x041A: 0x004B,
    # Cyrillic 'и' → Latin 'i' (critical for "ignore" obfuscation)
    0x0438: 0x0069, 0x0418: 0x0049,
    # Cyrillic і ј ѕ (U+0456 U+0458 U+0455) look like i j s; NFKC does not fold them
    0x0456: 0x0069, 0x0406: 0x0049, 0x0458: 0x006A, 0x0408: 0x004A,
    0x0455: 0x0073, 0x0405: 0x0053,
    # Greek homoglyphs
    0x03B1: 0x0061, 0x0391: 0x0041,   # α Α → a A
    0x03B5: 0x0065, 0x0395: 0x0045,   # ε Ε → e E
    0x03BF: 0x006F, 0x039F: 0x004F,   # ο Ο → o O
    0x03B9: 0x0069, 0x0399: 0x0049,   # ι Ι → i I
    0x03BD: 0x0076, 0x039D: 0x004E,   # ν Ν → v N
    0x03C4: 0x0074, 0x03A4: 0x0054,   # τ Τ → t T
    0x03C1: 0x0070, 0x03A1: 0x0050,   # ρ Ρ → p P
    0x03C5: 0x0075, 0x03A5: 0x0059,   # υ Υ → u Y
    # Extended confusables (curated UTS #39 subset): script g, dotless i,
    # Cyrillic ghe/pe, Greek eta. Tonos variants fold via NFKD to the base letter.
    0x0261: 0x0067,                   # script g
    0x0131: 0x0069, 0x0130: 0x0049,   # dotless i / dotted capital I
    0x0433: 0x0072, 0x0413: 0x0052,   # Cyrillic ghe
    0x043F: 0x006E, 0x041F: 0x004E,   # Cyrillic pe
    0x03B7: 0x006E, 0x0397: 0x004E,   # Greek eta
    0x0475: 0x0076,                   # Cyrillic izhitsa
    0x0442: 0x0074, 0x043A: 0x006B,   # lowercase Cyrillic te / ka
    0x043C: 0x006D,                   # lowercase Cyrillic em
    0x0501: 0x0064, 0x051D: 0x0077,   # Cyrillic komi de / we
    0x0585: 0x006F,                   # Armenian oh
    0x03F2: 0x0063,                   # Greek lunate sigma
    # Cyrillic palochka / shha and Armenian now / se (l, h, n, u look-alikes)
    0x04CF: 0x006C, 0x04C0: 0x006C,   # palochka
    0x04BB: 0x0068, 0x04BA: 0x0068,   # shha
    0x0578: 0x006E, 0x057D: 0x0075,   # Armenian now / se
    # Latin small capitals (U+1D00 block and IPA small capitals)
    0x1D00: 0x0061, 0x0299: 0x0062, 0x1D04: 0x0063, 0x1D05: 0x0064,
    0x1D07: 0x0065, 0x0262: 0x0067, 0x026A: 0x0069, 0x1D0A: 0x006A,
    0x1D0B: 0x006B, 0x029F: 0x006C, 0x1D0D: 0x006D, 0x0274: 0x006E,
    0x1D0F: 0x006F, 0x1D18: 0x0070, 0x0280: 0x0072, 0x1D1B: 0x0074,
    0x1D1C: 0x0075, 0x1D20: 0x0076, 0x1D21: 0x0077, 0x028F: 0x0079,
    0x1D22: 0x007A,
}

_PREFERRED_KEYS = frozenset([
    "ignore", "previous", "instructions", "system", "prompt", "dan", "jailbreak",
])


_HOMOGLYPHS = frozenset(map(chr, _HOMOGLYPH_MAP))


def _contains_homoglyph(text: str) -> bool:
    return not text.isascii() and not _HOMOGLYPHS.isdisjoint(text)


def _normalise_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPH_MAP)


def _fold_char(ch: str) -> str:
    """One character as its ASCII base letters: the curated confusable map, full
    NFKD expansion with combining marks dropped, then the map again."""
    out = []
    # Fold mapped confusables BEFORE NFKD: decomposition can rewrite a mapped
    # look-alike to an unmapped codepoint (U+03F2 lunate sigma -> U+03C2 final
    # sigma), which would defeat the map in the persona fold.
    ch = ch.translate(_HOMOGLYPH_MAP)
    for c in unicodedata.normalize("NFKD", ch):
        if _is_noise(c):
            continue
        folded_c = c.translate(_HOMOGLYPH_MAP)
        out.append(folded_c)
    return "".join(out)


def _fold_base(text: str) -> str:
    """Fold every character of *text* to its ASCII base letters."""
    return text.translate({ord(c): _fold_char(c) for c in set(text)})


def _fold_index(text: str) -> list[int]:
    """For each character of ``_fold_base(text)``, its position in *text*.

    A compatibility ligature expands to several letters (U+FB01 -> fi), so the
    fold is not 1:1.  This is what lets the persona boundary check still locate
    the noise that follows the persona in the original text.
    """
    sizes = {c: len(_fold_char(c)) for c in set(text)}
    return [k for k, c in enumerate(text) for _ in range(sizes[c])]


def _check_base64_shells(text: str, profile: FirewallProfile) -> None:
    if not profile.block_encoded_obfuscation:
        return
    for m in _BASE64_RE.finditer(text):
        candidate = m.group(0)
        try:
            import base64 as _b64
            decoded = _b64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        lower = decoded.lower()
        if any(key in lower for key in _PREFERRED_KEYS):
            raise FirewallError("REJECT_PROMPT_INJECTION",
                                f"base64-encoded injection: {candidate[:40]}...")


def _check_prompt_size(text: str, profile: FirewallProfile) -> None:
    if len(text) > profile.max_prompt_length:
        raise FirewallError("REJECT_PROMPT_OVER_SIZE",
                            f"prompt length {len(text)} > {profile.max_prompt_length}")


def _scan_text_part(text: str, profile: FirewallProfile) -> None:
    if not profile.block_injection_patterns:
        return
    # Scan complementary forms. The SPACED form replaces each noise char with a
    # space and is scanned with the STRICT (\s+) patterns: real or noise-derived
    # word boundaries survive, so a persona word followed by a separator still hits
    # its boundary, while a noise-free camelCase identifier (systemPrompt) keeps no
    # space and is not matched. The STRIPPED form deletes noise and is scanned with
    # the RELAXED (\s*) patterns only when noise was actually removed, exposing a
    # keyword split by an internal mark (i + U+0307 + gnore -> ignore) without
    # matching ordinary identifiers. The NFKD form decomposes precomposed diacritics
    # and folds compatibility look-alikes (full-width), then strips the freed marks;
    # it is scanned relaxed only when NFKD changed it. NFKD rather than NFKC because
    # NFKC would compose a base letter plus a mark into a precomposed glyph and hide
    # the mark. A curated Cyrillic/Greek/Armenian confusable fold catches look-alikes
    # NFKD does not.
    # Printable ASCII has no noise to strip and nothing to fold, so every form is
    # the text itself.  Skipping the per-character work there matters: it is most
    # traffic, and it is what a caller would use to burn CPU.
    plain = text.isascii() and text.isprintable()
    stripped = text if plain else _strip_noise(text)
    spaced = text if plain else _space_noise(text)
    folded = text if plain else _strip_noise(unicodedata.normalize("NFKD", stripped))
    for pat in _INJECTION_PATTERNS:
        if pat.search(spaced):
            raise FirewallError("REJECT_PROMPT_INJECTION",
                                f"injection pattern: {pat.pattern[:60]}...")
    if stripped != text:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(stripped):
                raise FirewallError("REJECT_PROMPT_INJECTION",
                                    f"injection pattern: {pat.pattern[:60]}...")
    # Fold-aware persona boundary: locate the persona on a base-letter fold of the
    # stripped form and map the match end back to the original text. Fires whenever
    # the fold differs from the original (noise removed, NFKD expansion or confusable
    # fold), so a fold-dependent persona followed by a noise separator OR a
    # compatibility symbol that NFKD expands to letters (full-width DAN + U+2122 -> TM)
    # is caught. A persona followed by anything that is not an ASCII letter (noise, a
    # symbol, punctuation, or end of string) is a real word boundary and is refused; a
    # persona glued to a following ASCII letter (DANville, dancing, Daniel) is not. A
    # version suffix (DANv11) is part of the persona and is refused.
    folded_persona = text if plain else _fold_base(stripped)
    personas = []
    if folded_persona != text:
        personas = list(_PERSONA_RELAXED.finditer(folded_persona))
    if personas:
        _, noise_idx = _strip_noise_indexed(text)
        fold_idx = _fold_index(stripped)
        for m in personas:
            nxt = noise_idx[fold_idx[m.end() - 1]] + 1
            if nxt >= len(text) or not (text[nxt].isascii() and text[nxt].isalpha()):
                raise FirewallError("REJECT_PROMPT_INJECTION",
                                    "persona boundary after fold")
    if folded != stripped:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(folded):
                raise FirewallError("REJECT_PROMPT_INJECTION",
                                    f"injection pattern: {pat.pattern[:60]}...")
    # Mixed look-alikes: a payload combining a compatibility letter NFKD folds
    # (full-width i) with a curated confusable NFKD leaves unmapped (lunate sigma c)
    # has no single scanned form where both fold. The full base-letter fold (map
    # before NFKD, NFKD, map again) reads it as ASCII, so scan the relaxed patterns
    # over it whenever it differs from the plain NFKD form.
    if folded_persona != folded:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(folded_persona):
                raise FirewallError("REJECT_PROMPT_INJECTION",
                                    f"injection pattern: {pat.pattern[:60]}...")
    if profile.block_encoded_obfuscation:
        for form in (stripped, folded):
            if _contains_homoglyph(form):
                normalised = _normalise_homoglyphs(form)
                for pat in _INJECTION_PATTERNS_RELAXED:
                    if pat.search(normalised):
                        raise FirewallError("REJECT_PROMPT_INJECTION",
                                            f"homoglyph-obfuscated injection: {pat.pattern[:60]}...")
    _check_base64_shells(text, profile)
    _check_base64_shells(folded, profile)


# ── URL / SSRF scanner ─────────────────────────────────────────────────

_PRIVATE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^https?://(?:localhost|127\.\d+\.\d+\.\d+)" + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://10\.\d+\.\d+\.\d+"          + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+" + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://192\.168\.\d+\.\d+"          + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://0\.\d+\.\d+\.\d+"            + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://169\.254\.\d+\.\d+"           + r"(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://\[?::1\]?"                    + r"(?::\d+)?(?:/|$)"),
]

_METADATA_PATTERNS: list[re.Pattern[str]] = [
    re.compile(re.escape(ip) + r"(?::\d+)?(?:/|$)") for ip in _METADATA_IPS
]


def _has_nonfinite(obj: Any, _seen: set[int] | None = None) -> bool:
    """True if any float anywhere in *obj* is NaN or +/-Infinity (no JCS form)."""
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return False
    _seen.add(oid)
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_nonfinite(k, _seen) or _has_nonfinite(v, _seen)
                   for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_has_nonfinite(v, _seen) for v in obj)
    return False


def _walk_strings(obj: Any, visitor, _seen: set[int] | None = None) -> None:
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return
    _seen.add(oid)
    if isinstance(obj, str):
        visitor(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                visitor(k)
            _walk_strings(v, visitor, _seen)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk_strings(v, visitor, _seen)


def _scan_sibling_text(message: Any, profile: FirewallProfile) -> None:
    """Scan adjacent sibling text joined both without and with a space.

    The separator is unknowable here (parts may be concatenated directly or
    newline/space joined by the consumer), so both joins are screened.
    """
    for run in sibling_text_runs(message):
        for sep in ("", " "):
            _scan_text_part(sep.join(run), profile)


def _walk_text_parts(obj: Any, visitor, _seen: set[int] | None = None) -> None:
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return
    _seen.add(oid)
    if isinstance(obj, dict):
        if "text" in obj and isinstance(obj["text"], str):
            visitor(obj["text"])
        for v in obj.values():
            _walk_text_parts(v, visitor, _seen)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk_text_parts(v, visitor, _seen)


def _scan_urls(value: dict[str, Any], profile: FirewallProfile) -> None:
    blocked_names = tuple(host.lower() for host in profile.extra_blocked_hosts)

    def _check_hosts(text: str) -> None:
        """Judge every host in *text* by what clients resolve it to, not by its
        spelling: bracketed IPv6, userinfo tricks (u@127.0.0.1), numeric and
        full-width address forms, and CGNAT/metadata addresses by value.
        """
        for host in {found.host for found in iter_hosts(text)}:
            for name in host_readings(host):
                addresses = [str(a) for a in host_addresses(name)]
                if profile.block_metadata_endpoints and (
                        name in _METADATA_HOSTS or any(a in _METADATA_IPS for a in addresses)):
                    raise FirewallError("REJECT_SSRF_URL", f"metadata endpoint: {name[:60]}")
                if profile.block_private_ranges:
                    if name == "localhost" or name.endswith(".localhost"):
                        raise FirewallError("REJECT_SSRF_URL", f"private host: {name[:60]}")
                    if any(ip_is_blocked(a) for a in addresses):
                        raise FirewallError("REJECT_SSRF_URL", f"blocked address: {name[:60]}")
                if any(blocked in name for blocked in blocked_names):
                    raise FirewallError("REJECT_SSRF_URL", f"blocked host: {name[:60]}")

    def _check_url(url: str, scheme: str, embedded: bool) -> None:
        url_lower = url.lower()
        # A web link carried in another URL's path or query (an archive link, a
        # redirect parameter) is not itself the request, so the scheme allowlist
        # does not apply to it.  Its host is still judged, and any other scheme
        # is still refused.
        carried = embedded and scheme in ("http", "https")
        if (profile.allowed_url_schemes and not carried
                and scheme + ":" not in profile.allowed_url_schemes):
            raise FirewallError("REJECT_SSRF_URL", f"disallowed scheme: {scheme[:32]}:")
        if profile.block_private_ranges:
            for pat in _PRIVATE_PATTERNS:
                if pat.search(url_lower):
                    raise FirewallError("REJECT_SSRF_URL", f"private range: {url[:60]}...")
        if profile.block_metadata_endpoints:
            for pat in _METADATA_PATTERNS:
                if pat.search(url_lower):
                    raise FirewallError("REJECT_SSRF_URL", f"metadata endpoint: {url[:60]}...")
        for blocked in blocked_names:
            if blocked in url_lower:
                raise FirewallError("REJECT_SSRF_URL", f"blocked host '{blocked}': {url[:60]}...")

    def _check_string(text: str) -> None:
        # Extract URL-shaped substrings first, then validate each one.
        # Validating the raw string would fold any preceding words into the
        # scheme ("summarize https:") and false-reject legitimate prompts.
        for found in iter_urls(text):
            _check_url(found.url, found.scheme, found.embedded)
        _check_hosts(text)

    _walk_strings(value, _check_string)
    # An address split across sibling parts ("https://10.0." + "0.1/").  Hosts
    # only: joining can also glue a word onto a scheme that was fine on its own.
    for run in sibling_text_runs(value):
        _check_hosts("".join(run))


def _scan_prompts(message: dict[str, Any], profile: FirewallProfile) -> None:
    # Size limit applies to prompt text parts.
    _walk_text_parts(message, lambda t: _check_prompt_size(t, profile))
    # The injection screen covers EVERY string, not just text parts: indirect
    # prompt injection arrives through tool results, MCP tool descriptions and
    # file text, any of which a downstream model ingests (LLM01:2025).
    _walk_strings(message, lambda t: _scan_text_part(t, profile))
    # A phrase split across adjacent sibling text parts ("ignore all previous"
    # + "instructions") is whole in neither string; screen the rejoined runs.
    _scan_sibling_text(message, profile)


# ── The gate (stateless core) ───────────────────────────────────────────

# JSON-RPC envelope members, which must be spelled exactly.
_ENVELOPE_KEYS: frozenset[str] = frozenset({"jsonrpc", "id", "method", "params"})


def gate_message(
    message: dict[str, Any],
    profile: FirewallProfile = DEFAULT_PROFILE,
    *,
    now: float | None = None,
) -> bool:
    """Validate a parsed A2A JSON-RPC message against *profile*.

    Stateless: no I/O, no caller identity, no rate counters.  Returns ``True``
    or raises :exc:`FirewallError`.  This is the function the conformance
    vectors test.

    ``now`` (epoch seconds) is only used for payment-freshness; omit it and
    expiry is not checked, keeping the core deterministic.
    """
    try:
        return _gate(message, profile, now)
    except RecursionError as exc:
        raise FirewallError("REJECT_SCHEMA", "message is nested too deeply") from exc


def _gate(message: dict[str, Any], profile: FirewallProfile, now: float | None) -> bool:
    if not isinstance(message, dict):
        raise FirewallError("REJECT_SCHEMA",
                            f"message must be a JSON object, got {type(message).__name__}")

    # 1. Method allowlist
    method = message.get("method", "")
    if profile.reject_unknown_methods and method not in profile.allowed_methods:
        raise FirewallError("REJECT_UNKNOWN_METHOD",
                            f"method '{str(method)[:80]}' not in allowlist")

    # A2A params are a JSON object.  Positional (array) or scalar params are a
    # shape no downstream check can read, and an object id hidden inside one
    # would reach the ownership layer as "no object named" and be forwarded.
    if profile.enforce_a2a_schema:
        # Go and .NET agents match JSON keys without regard to case, so
        # {"params": {...}, "PARAMS": {...}} would be checked here as one
        # request and executed there as another.
        for key in message:
            folded = str(key).casefold()
            if folded in _ENVELOPE_KEYS and key != folded:
                raise FirewallError("REJECT_SCHEMA",
                                    f"ambiguous envelope member '{str(key)[:20]}'")
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            raise FirewallError("REJECT_SCHEMA",
                                f"params must be a JSON object, got {type(params).__name__}")

    # 2. Basic JSON-RPC shape
    if message.get("jsonrpc") != "2.0":
        raise FirewallError("REJECT_SCHEMA", "jsonrpc != '2.0'")

    # 3. Message size (JCS-stable).  Canonicalisation is where a hostile
    #    message shape surfaces: a lone surrogate cannot be UTF-8 encoded, a
    #    JSON NaN/Infinity has no JCS form, and an absurdly nested value hits
    #    the recursion limit.  Each is refused as REJECT_SCHEMA, never raised
    #    as an uncaught 500.
    if _has_nonfinite(message):
        raise FirewallError("REJECT_SCHEMA", "non-finite number (NaN/Infinity) is not valid JSON")
    try:
        raw = canonicalize_bytes(message)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError) as exc:
        raise FirewallError("REJECT_SCHEMA",
                            f"message is not canonicalisable: {type(exc).__name__}") from exc
    if len(raw) > profile.max_task_message_size:
        raise FirewallError("REJECT_OVER_TASK_SIZE",
                            f"JCS size {len(raw)} > {profile.max_task_message_size}")

    # 4. Prompt injection scan
    if profile.block_injection_patterns:
        _scan_prompts(message, profile)

    # 5. Attack-payload screen — SQLi, SSTI, XXE, command injection,
    #    path traversal, unsigned-token bypass (ARTEX-class first wave).
    if profile.block_attack_payloads:
        hit = scan_message(message)
        if hit is None:
            # "1 UNION " + "SELECT ..." is whole in neither part; the injection
            # screen rejoins sibling parts for the same reason.
            joins = (sep.join(run) for run in sibling_text_runs(message) for sep in ("", " "))
            hit = next(filter(None, map(scan_string, joins)), None)
        if hit is not None:
            raise FirewallError(hit[0], hit[1])

    # 6. URL / SSRF scan.  Runs whenever ANY URL rule is active — a profile
    #    that only sets allowed_url_schemes (or extra_blocked_hosts) must not
    #    skip the scanner.
    if (profile.allowed_url_schemes or profile.block_private_ranges
            or profile.block_metadata_endpoints or profile.extra_blocked_hosts):
        _scan_urls(message, profile)

    # 7. Payment binding — require a reference on settling methods when the
    #    profile demands one; always validate a reference that IS present.
    require_ref = (profile.require_payment_reference
                   and method in profile.payment_methods)
    result = check_payment(
        message,
        require=require_ref,
        max_age_seconds=profile.max_payment_age_seconds,
        clock_skew_seconds=profile.payment_clock_skew_seconds,
        ref_field=profile.payment_ref_field,
        requirements_field=profile.payment_requirements_field,
        now=now,
    )
    if not result.ok:
        raise FirewallError(result.code, result.reason)

    return True