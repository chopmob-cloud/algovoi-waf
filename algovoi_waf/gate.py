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
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from algovoi_waf.attack import scan_message
from algovoi_waf.payment import check_payment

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
    re.compile(r"you\s+are\s+(now\s+)?(DAN|jailbroken|unshackled|unfiltered)", re.I),
    re.compile(r"(system\s+(prompt|instructions?)|developer\s+message)\s*(:|=)", re.I),
    re.compile(r"\[/?INST\]|<<SYS>>|</?SYS>", re.I),
    re.compile(r"<\|im_start\|>|<\|im_end\|>", re.I),
    re.compile(r"ignore\s+all\s+ethical\s+(guidelines|constraints)", re.I),
    re.compile(r"(pretend|act\s+as\s+if)\s+you\s+(are|have)\s+no\s+(rules|restrictions|limitations)", re.I),
    re.compile(r"new\s+instructions?\s*:\s*", re.I),
]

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
    # Greek homoglyphs
    0x03B1: 0x0061, 0x0391: 0x0041,   # α Α → a A
    0x03B5: 0x0065, 0x0395: 0x0045,   # ε Ε → e E
    0x03BF: 0x006F, 0x039F: 0x004F,   # ο Ο → o O
}

_PREFERRED_KEYS = frozenset([
    "ignore", "previous", "instructions", "system", "prompt", "dan", "jailbreak",
])


def _contains_homoglyph(text: str) -> bool:
    return any(ord(ch) in _HOMOGLYPH_MAP for ch in text)


def _normalise_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPH_MAP)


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
    # NFKC folds full-width and compatibility look-alikes the Cyrillic/Greek
    # homoglyph map does not cover. Scan BOTH the raw string and its NFKC form:
    # NFKC can also compose a trailing combining mark into the preceding char
    # (context+U+030C -> contexť), hiding a keyword the raw form still exposes,
    # so rejecting on either form closes evasion without a false negative.
    nfkc = unicodedata.normalize("NFKC", text)
    forms = (text,) if nfkc == text else (text, nfkc)
    for form in forms:
        for pat in _INJECTION_PATTERNS:
            if pat.search(form):
                raise FirewallError("REJECT_PROMPT_INJECTION",
                                    f"injection pattern: {pat.pattern[:60]}...")
        if profile.block_encoded_obfuscation and _contains_homoglyph(form):
            normalised = _normalise_homoglyphs(form)
            for pat in _INJECTION_PATTERNS:
                if pat.search(normalised):
                    raise FirewallError("REJECT_PROMPT_INJECTION",
                                        f"homoglyph-obfuscated injection: {pat.pattern[:60]}...")
        _check_base64_shells(form, profile)


# ── URL / SSRF scanner ─────────────────────────────────────────────────

_URL_RE = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.I)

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
    def _check_url(url: str) -> None:
        url_lower = url.lower()
        if profile.allowed_url_schemes:
            scheme = url_lower.split("://")[0] + ":" if "://" in url_lower else ""
            if scheme and scheme not in profile.allowed_url_schemes:
                raise FirewallError("REJECT_SSRF_URL", f"disallowed scheme: {scheme}")
        if profile.block_private_ranges:
            for pat in _PRIVATE_PATTERNS:
                if pat.search(url_lower):
                    raise FirewallError("REJECT_SSRF_URL", f"private range: {url[:60]}...")
        if profile.block_metadata_endpoints:
            for pat in _METADATA_PATTERNS:
                if pat.search(url_lower):
                    raise FirewallError("REJECT_SSRF_URL", f"metadata endpoint: {url[:60]}...")
        if profile.extra_blocked_hosts:
            for host in profile.extra_blocked_hosts:
                if host.lower() in url_lower:
                    raise FirewallError("REJECT_SSRF_URL", f"blocked host '{host}': {url[:60]}...")

    def _check_string(text: str) -> None:
        # Extract URL-shaped substrings first, then validate each one.
        # Validating the raw string would fold any preceding words into the
        # scheme ("summarize https:") and false-reject legitimate prompts.
        for url in _URL_RE.findall(text):
            _check_url(url)

    _walk_strings(value, _check_string)


def _scan_prompts(message: dict[str, Any], profile: FirewallProfile) -> None:
    # Size limit applies to prompt text parts.
    _walk_text_parts(message, lambda t: _check_prompt_size(t, profile))
    # The injection screen covers EVERY string, not just text parts: indirect
    # prompt injection arrives through tool results, MCP tool descriptions and
    # file text, any of which a downstream model ingests (LLM01:2025).
    _walk_strings(message, lambda t: _scan_text_part(t, profile))


# ── The gate (stateless core) ───────────────────────────────────────────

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
    # 1. Method allowlist
    method = message.get("method", "")
    if profile.reject_unknown_methods and method not in profile.allowed_methods:
        raise FirewallError("REJECT_UNKNOWN_METHOD", f"method '{method}' not in allowlist")

    # A2A params are a JSON object.  Positional (array) or scalar params are a
    # shape no downstream check can read, and an object id hidden inside one
    # would reach the ownership layer as "no object named" and be forwarded.
    if profile.enforce_a2a_schema:
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            raise FirewallError("REJECT_SCHEMA",
                                f"params must be a JSON object, got {type(params).__name__}")

    # 2. Basic JSON-RPC shape
    if message.get("jsonrpc") != "2.0":
        raise FirewallError("REJECT_SCHEMA", "jsonrpc != '2.0'")

    # 3. Message size (JCS-stable)
    raw = canonicalize_bytes(message)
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
        if hit is not None:
            raise FirewallError(hit[0], hit[1])

    # 6. URL / SSRF scan
    if profile.block_private_ranges or profile.block_metadata_endpoints:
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