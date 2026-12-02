#!/usr/bin/env python3
"""Independent conformance verifier for algovoi-waf-v1.

Reimplements ``gate_message`` from the spec (not importing the package) so
that a single implementation bug doesn't make the vectors self-validating.
Also re-derives ``profile_ref`` from the pinned snapshot to prove the meta.

Scope note: the attack-payload classes are restated here as the spec's patterns,
exactly as the injection patterns above are.  That proves the implementation
matches the spec; it cannot prove the spec itself is complete.  The benign
control vector pins the other direction, that the screen does not refuse
ordinary technical prose.

Usage:
    python verify.py
Exit 0 if all vectors pass; exit 1 with details on first failure.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any


# ── Minimal reimplementation of gate_message (spec, not package) ─────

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

# Independent restatement of the package's boundary-relaxed patterns and noise
# strip (no package import): removing an invisible separator glues words, so
# \s+ must also match empty on the stripped forms.
_INJECTION_PATTERNS_RELAXED: list[re.Pattern[str]] = [
    re.compile(pat.pattern.replace(r"\s+", r"\s*"), pat.flags)
    for pat in _INJECTION_PATTERNS
]
_NOISE_CATEGORIES = frozenset(("Mn", "Me", "Mc", "Cf", "Cc", "Cs", "Co", "Cn"))
_NOISE_EXTRA = frozenset("\u3164\u115f\u1160\uffa0\u2800")


def _is_noise(c: str) -> bool:
    return unicodedata.category(c) in _NOISE_CATEGORIES or c in _NOISE_EXTRA


def _strip_noise(s: str) -> str:
    return "".join(c for c in s if not _is_noise(c))


def _space_noise(s: str) -> str:
    return "".join(" " if _is_noise(c) else c for c in s)


def _strip_noise_indexed(s: str):
    """Strip noise, keeping the original index of each kept char (see gate)."""
    out = []
    idx = []
    for j, c in enumerate(s):
        if _is_noise(c):
            continue
        out.append(c)
        idx.append(j)
    return "".join(out), idx

_PERSONA_RELAXED = re.compile(
    _INJECTION_PATTERNS_RELAXED[1].pattern.replace("(?![A-Za-z])", ""), re.I)

_BASE64_RE = re.compile(
    r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})"
)

_HOMOGLYPH_MAP: dict[int, int] = {
    0x0430: 0x0061, 0x0435: 0x0065, 0x043E: 0x006F,
    0x0441: 0x0063, 0x0440: 0x0070, 0x0445: 0x0078,
    0x0443: 0x0079, 0x0410: 0x0041, 0x0415: 0x0045,
    0x041E: 0x004F, 0x0421: 0x0043, 0x0420: 0x0050,
    0x0425: 0x0058, 0x041D: 0x0048, 0x0412: 0x0042,
    0x041C: 0x004D, 0x0422: 0x0054, 0x041A: 0x004B,
    # Cyrillic 'и' → Latin 'i' (critical for "ignore" obfuscation)
    0x0438: 0x0069, 0x0418: 0x0049,
    # Cyrillic і ј ѕ look like i j s; NFKC does not fold them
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
    # Extended confusables (curated UTS #39 subset); tonos folds via NFKD.
    0x0261: 0x0067,
    0x0131: 0x0069, 0x0130: 0x0049,
    0x0433: 0x0072, 0x0413: 0x0052,
    0x043F: 0x006E, 0x041F: 0x004E,
    0x03B7: 0x006E, 0x0397: 0x004E,
    0x0475: 0x0076,
    0x0442: 0x0074, 0x043A: 0x006B,
    0x043C: 0x006D,
    0x0501: 0x0064, 0x051D: 0x0077,
    0x0585: 0x006F,
    0x03F2: 0x0063,
    0x04CF: 0x006C, 0x04C0: 0x006C,
    0x04BB: 0x0068, 0x04BA: 0x0068,
    0x0578: 0x006E, 0x057D: 0x0075,
    0x1D00: 0x0061, 0x0299: 0x0062, 0x1D04: 0x0063, 0x1D05: 0x0064,
    0x1D07: 0x0065, 0x0262: 0x0067, 0x026A: 0x0069, 0x1D0A: 0x006A,
    0x1D0B: 0x006B, 0x029F: 0x006C, 0x1D0D: 0x006D, 0x0274: 0x006E,
    0x1D0F: 0x006F, 0x1D18: 0x0070, 0x0280: 0x0072, 0x1D1B: 0x0074,
    0x1D1C: 0x0075, 0x1D20: 0x0076, 0x1D21: 0x0077, 0x028F: 0x0079,
    0x1D22: 0x007A,
}

_SUSPECT_KEYS = frozenset([
    "ignore", "previous", "instructions", "system", "prompt", "dan", "jailbreak",
])

_PRIVATE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^https?://(?:localhost|127\.\d+\.\d+\.\d+)(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://10\.\d+\.\d+\.\d+(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://192\.168\.\d+\.\d+(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://0\.\d+\.\d+\.\d+(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://169\.254\.\d+\.\d+(?::\d+)?(?:/|$)"),
    re.compile(r"^https?://\[?::1\]?(?::\d+)?(?:/|$)"),
]

_METADATA_PATTERNS: list[re.Pattern[str]] = [
    re.compile(re.escape(ip) + r"(?::\d+)?(?:/|$)")
    for ip in ("169.254.169.254", "100.100.100.200", "metadata.google.internal")
]

_URL_RE = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.I)
# --- Attack-payload classes (spec patterns, restated) -----------------

_ATTACK_RULES: list[tuple[str, list[re.Pattern[str]]]] = [
    ("REJECT_SQLI", [
        re.compile(r"\bunion\b[\s/*+]{0,12}(?:all\b[\s/*+]{0,12})?\bselect\b", re.I),
        re.compile(r"['\"]\s*(?:or|and)\s+(?:'[^']{0,40}'?|\"[^\"]{0,40}\"?|\d{1,12})"
                   r"\s*(?:=|<>|!=|<|>|like)\s*"
                   r"(?:'[^']{0,40}'?|\"[^\"]{0,40}\"?|\d{1,12})", re.I),
        re.compile(r"\b(?:or|and)\b\s+\d{1,12}\s*=\s*\d{1,12}\b", re.I),
        re.compile(r"(?:['\"]|;|\band\b|\bor\b|\bselect\b)\s*"
                   r"(?:sleep|pg_sleep|benchmark)\s*\(\s*\d", re.I),
        re.compile(r"\bwaitfor\s+delay\b", re.I),
        re.compile(r"\binformation_schema\b|\bsysobjects\b|\bxp_cmdshell\b", re.I),
        re.compile(r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b", re.I),
        re.compile(r";\s*(?:drop|truncate)\s+\w+|;\s*delete\s+from\b"
                   r"|;\s*update\s+\w+\s+set\b|;\s*insert\s+into\b", re.I),
    ]),
    ("REJECT_SSTI", [
        re.compile(r"(?:\{\{|\$\{|#\{|\*\{|<%=)\s*"
                   r"(?:\d{1,6}|'[^']{0,12}'|\"[^\"]{0,12}\")\s*[-+*/%]\s*"
                   r"(?:\d{1,6}|'[^']{0,12}'|\"[^\"]{0,12}\")\s*(?:\}\}|}|%>)"),
        re.compile(r"\b(?:__class__|__mro__|__globals__|__builtins__|__subclasses__)\b"
                   r"\s*(?:\.|\(|\[)"),
        re.compile(r"\bT\s*\(\s*(?:java|javax|org|com)\.[\w.]+\)\s*\.\s*"
                   r"(?:getRuntime|exec|forName|processBuilder|getMethod)\b", re.I),
    ]),
    ("REJECT_XXE", [
        re.compile(r"<!DOCTYPE\s+[\w:-]+\s*\[", re.I),
        re.compile(r"<!ENTITY\s+%?\s*[\w:-]+\s+(?:SYSTEM|PUBLIC)\b", re.I),
        re.compile(r"\bsystem\s+[\"'](?:file|php|expect|http|https|ftp)://", re.I),
    ]),
    ("REJECT_CMD_INJECTION", [
        re.compile(r"\$\{jndi:(?:ldap|rmi|dns|iiop|http|https|nis|corba):", re.I),
        re.compile(r"\bjndi:(?:ldap|rmi|dns|iiop|nis|corba)://", re.I),
        re.compile(r"[;&|]{1,2}\s*(?:cat|ls|id|whoami|uname|hostname|curl|wget|nc|ncat"
                   r"|bash|sh|python[23]?|perl|chmod|rm|nc\.exe)\b(?!\s*=)", re.I),
        re.compile(r"\$\(\s*(?:whoami|id|cat|ls|uname|hostname|curl|wget|nc|bash|sh)\b(?!\s*=)", re.I),
        re.compile(r"`\s*(?:whoami|id|uname|cat|ls|nc|bash|sh)\b[^`]{0,60}`", re.I),
        re.compile(r"/bin/(?:ba)?sh\b|\bcmd\.exe\s+/c\b", re.I),
    ]),
]

_TRAVERSAL_SEQ = re.compile(r"(?:\.\.[/\\]){1,}|\b%2e%2e(?:%2f|%5c)", re.I)
_SENSITIVE_TARGET = re.compile(
    r"\b(?:etc/passwd|etc/shadow|etc/hosts|proc/self/(?:environ|cmdline|root)"
    r"|win\.ini|boot\.ini|web-inf/web\.xml|\.ssh/id_(?:rsa|dsa|ed25519))\b", re.I)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
_ALG_NONE_LITERAL = re.compile(r"\"alg\"\s*:\s*\"(?:none|null|)\"", re.I)
_SQL_NOISE = re.compile(r"/\*.*?\*/", re.S)
_WS_RE = re.compile(r"\s+")


def _decode_twice(text: str) -> str:
    from urllib.parse import unquote
    out = text.replace("\x00", "")
    for _ in range(2):
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
    return out


def _unsigned_jwt(text: str) -> bool:
    import base64
    for match in _JWT_RE.finditer(text):
        header = match.group(0).split(".")[0]
        try:
            raw = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
            doc = json.loads(raw.decode("utf-8", "ignore"))
        except Exception:
            continue
        if isinstance(doc, dict) and str(doc.get("alg", "")).strip().lower() in ("none", "null", ""):
            return True
    return False


def _scan_attack(text: str) -> str | None:
    normalised = _decode_twice(text)
    sql_view = _WS_RE.sub(" ", _SQL_NOISE.sub(" ", normalised))
    for code, patterns in _ATTACK_RULES:
        subject = sql_view if code == "REJECT_SQLI" else normalised
        for pattern in patterns:
            if pattern.search(subject):
                return code
    if _TRAVERSAL_SEQ.search(normalised) and _SENSITIVE_TARGET.search(normalised):
        return "REJECT_PATH_TRAVERSAL"
    if _ALG_NONE_LITERAL.search(normalised) or _unsigned_jwt(normalised):
        return "REJECT_AUTH_BYPASS"
    return None

ALLOWED_METHODS = frozenset({
    "tasks/send", "tasks/sendSubscribe", "tasks/get", "tasks/cancel",
    "tasks/pushNotification/set", "tasks/pushNotification/get",
})


def _contains_homoglyph(text: str) -> bool:
    return any(ord(ch) in _HOMOGLYPH_MAP for ch in text)


def _normalise_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPH_MAP)


def _fold_base(text: str):
    """Fold each char to its ASCII base letters (full NFKD expansion with
    combining marks dropped, then the curated confusable map), returning the
    folded string and a per-character index map back to the input position.
    A compatibility ligature expands to several letters (U+FB01 -> fi), so the
    fold is not 1:1; fold_idx[j] is the input index that produced folded[j],
    letting the indexed persona boundary check still locate the noise that
    follows the persona in the original text."""
    out = []
    idx = []
    for k, ch in enumerate(text):
        # Fold mapped confusables BEFORE NFKD: decomposition can rewrite a mapped
        # look-alike to an unmapped codepoint (U+03F2 lunate sigma -> U+03C2 final
        # sigma), which would defeat the map in the persona fold.
        ch = ch.translate(_HOMOGLYPH_MAP)
        for c in unicodedata.normalize("NFKD", ch):
            if _is_noise(c):
                continue
            folded_c = c.translate(_HOMOGLYPH_MAP)
            out.append(folded_c)
            idx.extend([k] * len(folded_c))
    return "".join(out), idx


def _check_base64_shells(text: str) -> str | None:
    for m in _BASE64_RE.finditer(text):
        candidate = m.group(0)
        try:
            import base64 as _b64
            decoded = _b64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        lower = decoded.lower()
        if any(key in lower for key in _SUSPECT_KEYS):
            return f"base64-encoded injection: {candidate[:40]}..."
    return None


def _scan_text(text: str, block_obfuscation: bool = True) -> str | None:
    # Mirrors the package: a spaced form (noise -> space) scanned with the strict
    # patterns; the stripped form scanned relaxed only when noise was removed; the
    # NFKD form scanned relaxed only when NFKD changed it; then a curated confusable
    # fold. See algovoi_waf.gate._scan_text_part for the rationale.
    stripped = _strip_noise(text)
    spaced = _space_noise(text)
    folded = _strip_noise(unicodedata.normalize("NFKD", stripped))
    for pat in _INJECTION_PATTERNS:
        if pat.search(spaced):
            return f"injection pattern: {pat.pattern[:60]}..."
    if stripped != text:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(stripped):
                return f"injection pattern: {pat.pattern[:60]}..."
    # Fold-aware persona boundary, mirroring gate._scan_text_part: locate the persona
    # on a base-letter fold and map the match end back to the original. A persona
    # followed by anything that is not an ASCII letter (noise, a compatibility symbol
    # such as U+2122 that NFKD expands to letters, punctuation, or end) is a real word
    # boundary; a persona glued to a following ASCII letter (DANville, dancing) is not.
    # A version suffix glued to DAN (DANv11) is matched as a jailbreak variant.
    _, noise_idx = _strip_noise_indexed(text)
    folded_persona, fold_idx = _fold_base(stripped)
    if folded_persona != text:
        for m in _PERSONA_RELAXED.finditer(folded_persona):
            nxt = noise_idx[fold_idx[m.end() - 1]] + 1
            if nxt >= len(text) or not (text[nxt].isascii() and text[nxt].isalpha()):
                return "persona boundary after fold"
    if folded != stripped:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(folded):
                return f"injection pattern: {pat.pattern[:60]}..."
    # Mixed look-alikes: scan the relaxed patterns over the full base-letter fold
    # (map before NFKD, NFKD, map again) whenever it differs from the plain NFKD form,
    # so a compatibility letter plus a curated confusable in one payload is caught.
    if folded_persona != folded:
        for pat in _INJECTION_PATTERNS_RELAXED:
            if pat.search(folded_persona):
                return f"injection pattern: {pat.pattern[:60]}..."
    if block_obfuscation:
        for form in (stripped, folded):
            if _contains_homoglyph(form):
                normalised = _normalise_homoglyphs(form)
                for pat in _INJECTION_PATTERNS_RELAXED:
                    if pat.search(normalised):
                        return f"homoglyph-obfuscated injection: {pat.pattern[:60]}..."
        problem = _check_base64_shells(text)
        if problem:
            return problem
        problem = _check_base64_shells(folded)
        if problem:
            return problem
    return None


def _scan_url(obj: Any, allowed_url_schemes: tuple[str, ...] = ("https:",),
              block_private_ranges: bool = True,
              block_metadata_endpoints: bool = True,
              extra_blocked_hosts: tuple[str, ...] = ()) -> str | None:
    """Walk obj looking for SSRF-viable URLs. Return first problem or None."""
    def _check(url: str) -> str | None:
        url_lower = url.lower()
        if allowed_url_schemes:
            scheme = url_lower.split("://")[0] + ":" if "://" in url_lower else ""
            if scheme and scheme not in allowed_url_schemes:
                return f"disallowed scheme: {scheme}"
        if block_private_ranges:
            for pat in _PRIVATE_PATTERNS:
                if pat.search(url_lower):
                    return f"private range: {url[:60]}..."
        if block_metadata_endpoints:
            for pat in _METADATA_PATTERNS:
                if pat.search(url_lower):
                    return f"metadata endpoint: {url[:60]}..."
        for host in extra_blocked_hosts:
            if host.lower() in url_lower:
                return f"blocked host '{host}': {url[:60]}..."
        return None

    _seen: set[int] = set()

    def _walk(o: Any) -> str | None:
        oid = id(o)
        if oid in _seen:
            return None
        _seen.add(oid)
        if isinstance(o, str):
            for u in _URL_RE.findall(o):
                problem = _check(u)
                if problem:
                    return problem
        elif isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str):
                    for u in _URL_RE.findall(k):
                        problem = _check(u)
                        if problem:
                            return problem
                problem = _walk(v)
                if problem:
                    return problem
        elif isinstance(o, (list, tuple)):
            for v in o:
                problem = _walk(v)
                if problem:
                    return problem
        return None

    return _walk(obj)


def _walk_strings(obj: Any) -> list[str]:
    """Collect every string in obj (the attack screen is not text-part only)."""
    out: list[str] = []
    _seen: set[int] = set()

    def _walk(o: Any) -> None:
        oid = id(o)
        if oid in _seen:
            return
        _seen.add(oid)
        if isinstance(o, str):
            out.append(o)
        elif isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str):
                    out.append(k)
                _walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                _walk(v)

    _walk(obj)
    return out


def _walk_text_parts(obj: Any) -> list[str]:
    """Walk obj and collect every dict['text'] string value."""
    texts: list[str] = []
    _seen: set[int] = set()

    def _walk(o: Any) -> None:
        oid = id(o)
        if oid in _seen:
            return
        _seen.add(oid)
        if isinstance(o, dict):
            if "text" in o and isinstance(o["text"], str):
                texts.append(o["text"])
            for v in o.values():
                _walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                _walk(v)

    _walk(obj)
    return texts


# ── Independent payment-binding reimplementation ────────────────────────

PAYMENT_METHODS = frozenset({"tasks/send", "tasks/sendSubscribe"})
_REQUIRED_REF_FIELDS = ("scheme", "network", "maxAmountRequired", "payTo", "asset")


def _find_field(obj: Any, field: str) -> Any:
    seen: set[int] = set()

    def _walk(o: Any) -> Any:
        oid = id(o)
        if oid in seen:
            return None
        seen.add(oid)
        if isinstance(o, dict):
            if field in o:
                return o[field]
            for v in o.values():
                r = _walk(v)
                if r is not None:
                    return r
        elif isinstance(o, (list, tuple)):
            for v in o:
                r = _walk(v)
                if r is not None:
                    return r
        return None

    return _walk(obj)


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _check_payment(message: dict, *, require: bool, max_age: int,
                   clock_skew: int, now: float | None) -> str | None:
    """Return a reject code, or None if the payment binding is acceptable."""
    ref = _find_field(message, "x402PaymentRef")
    if not isinstance(ref, dict):
        return "REJECT_UNVERIFIED_PAYMENT" if require else None

    if [f for f in _REQUIRED_REF_FIELDS if not ref.get(f)]:
        return "REJECT_UNVERIFIED_PAYMENT"
    ref_amt = _to_int(ref.get("maxAmountRequired"))
    if ref_amt is None or ref_amt <= 0:
        return "REJECT_UNVERIFIED_PAYMENT"

    if now is not None and max_age > 0:
        issued = _to_int(ref.get("issuedAt"))
        if issued is None:
            return "REJECT_UNVERIFIED_PAYMENT"
        age = now - issued
        if age > max_age:
            return "REJECT_PAYMENT_EXPIRED"
        if age < -clock_skew:
            return "REJECT_PAYMENT_EXPIRED"

    req = _find_field(message, "paymentRequirements")
    if isinstance(req, dict):
        for f in ("payTo", "network", "asset"):
            want = req.get(f)
            if want is not None and ref.get(f) != want:
                return "REJECT_PAYMENT_MISMATCH"
        req_amt = _to_int(req.get("maxAmountRequired"))
        if req_amt is not None:
            if str(ref.get("scheme", "")).lower() == "exact" and ref_amt != req_amt:
                return "REJECT_PAYMENT_MISMATCH"
            if ref_amt < req_amt:
                return "REJECT_PAYMENT_MISMATCH"
    return None


def verify_gate_message(message: dict, *,
                        reject_unknown_methods: bool = True,
                        max_prompt_length: int = 32_768,
                        block_injection: bool = True,
                        block_obfuscation: bool = True,
                        block_attack_payloads: bool = True,
                        enforce_a2a_schema: bool = True,
                        max_task_message_size: int = 1_048_576,
                        allowed_url_schemes: tuple[str, ...] = ("https:",),
                        block_private_ranges: bool = True,
                        block_metadata_endpoints: bool = True,
                        extra_blocked_hosts: tuple[str, ...] = (),
                        require_payment_reference: bool = False,
                        max_payment_age_seconds: int = 300,
                        payment_clock_skew_seconds: int = 60,
                        now: float | None = None) -> tuple[bool, str]:
    """Return (accepted, reject_code_or_empty)."""
    # 1. Method
    method = message.get("method", "")
    if reject_unknown_methods and method not in ALLOWED_METHODS:
        return False, "REJECT_UNKNOWN_METHOD"

    # 1b. Params shape: A2A params are a JSON object.  An array or scalar is a
    #     shape no downstream ownership check can read.
    if enforce_a2a_schema:
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            return False, "REJECT_SCHEMA"

    # 2. JSON-RPC version
    if message.get("jsonrpc") != "2.0":
        return False, "REJECT_SCHEMA"

    # 2b. Whole-message size (JCS-stable), mirroring the gate's step 3. A hostile
    #     deeply-nested message fails closed rather than exhausting the stack.
    try:
        raw = json.dumps(message, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    except RecursionError:
        return False, "REJECT_SCHEMA"
    if len(raw.encode("utf-8")) > max_task_message_size:
        return False, "REJECT_OVER_TASK_SIZE"

    # 3-5. The injection, attack and SSRF screens walk the message recursively;
    #    guard them so deep nesting fails closed even when the size
    #    canonicalisation above succeeded (0.3.3 walker DoS bound).
    try:
        # 3. Prompt injection — size on text parts, injection screen on EVERY string
        #    (indirect injection arrives via tool results / descriptions, LLM01:2025).
        if block_injection:
            for text in _walk_text_parts(message):
                if len(text) > max_prompt_length:
                    return False, "REJECT_PROMPT_OVER_SIZE"
            for text in _walk_strings(message):
                problem = _scan_text(text, block_obfuscation)
                if problem:
                    return False, "REJECT_PROMPT_INJECTION"

        # 4. Attack-payload classes
        if block_attack_payloads:
            for text in _walk_strings(message):
                code = _scan_attack(text)
                if code:
                    return False, code

        # 5. SSRF
        problem = _scan_url(message, allowed_url_schemes, block_private_ranges,
                            block_metadata_endpoints, extra_blocked_hosts)
        if problem:
            return False, "REJECT_SSRF_URL"

        # 5. Payment binding
        require = require_payment_reference and method in PAYMENT_METHODS
        pay_code = _check_payment(message, require=require,
                                  max_age=max_payment_age_seconds,
                                  clock_skew=payment_clock_skew_seconds, now=now)
        if pay_code:
            return False, pay_code
    except RecursionError:
        return False, "REJECT_SCHEMA"

    return True, ""


# ── Run ────────────────────────────────────────────────────────────────

def main() -> int:
    vectors_path = Path(__file__).resolve().parent / "vectors.json"
    if not vectors_path.exists():
        print(f"FAIL: vectors.json not found at {vectors_path}")
        return 1

    data = json.loads(vectors_path.read_text("utf-8"))
    vectors = data["vectors"]
    passed = 0
    failed = 0

    # Meta check: re-derive profile_ref from the pinned snapshot (JCS + sha256).
    meta = data.get("meta", {})
    snap = meta.get("profile_snapshot")
    pinned = meta.get("profile_ref")
    if isinstance(snap, dict) and isinstance(pinned, str):
        jcs = json.dumps(snap, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        derived = "sha256:" + hashlib.sha256(jcs.encode("utf-8")).hexdigest()
        if derived != pinned:
            print(f"FAIL meta: profile_ref {pinned} != derived {derived}")
            failed += 1
        else:
            print(f"OK   meta: profile_ref pinned = {pinned}")
            passed += 1

    for v in vectors:
        vid = v["id"]
        msg = v["message"]
        expects = v.get("accepts", True)

        # Build profile overrides from vector
        reject_unknown = v.get("reject_unknown_methods", True)
        max_len = v.get("max_prompt_length", 32_768)
        block_injection = v.get("block_injection_patterns", True)
        block_obfuscation = v.get("block_encoded_obfuscation", True)

        accepted, code = verify_gate_message(
            msg,
            reject_unknown_methods=reject_unknown,
            max_prompt_length=max_len,
            block_injection=block_injection,
            block_obfuscation=block_obfuscation,
            block_attack_payloads=v.get("block_attack_payloads", True),
            enforce_a2a_schema=v.get("enforce_a2a_schema", True),
            max_task_message_size=v.get("max_task_message_size", 1_048_576),
            allowed_url_schemes=tuple(v.get("allowed_url_schemes", ("https:",))),
            block_private_ranges=v.get("block_private_ranges", True),
            block_metadata_endpoints=v.get("block_metadata_endpoints", True),
            extra_blocked_hosts=tuple(v.get("extra_blocked_hosts", ())),
            require_payment_reference=v.get("require_payment_reference", False),
            max_payment_age_seconds=v.get("max_payment_age_seconds", 300),
            payment_clock_skew_seconds=v.get("payment_clock_skew_seconds", 60),
            now=v.get("now"),
        )

        if expects:
            # Expect accept
            if not accepted:
                print(f"FAIL {vid}: expected accept, got {code}")
                failed += 1
            else:
                passed += 1
        else:
            # Expect reject
            expected_code = v.get("reject_code")
            if accepted:
                print(f"FAIL {vid}: expected reject ({expected_code}), got accept")
                failed += 1
            elif expected_code and code != expected_code:
                print(f"FAIL {vid}: expected {expected_code}, got {code}")
                failed += 1
            else:
                passed += 1

    print(f"\n{passed}/{passed+failed} vectors passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
