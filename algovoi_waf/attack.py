"""Stateless attack-payload screen: the classes an autonomous pentester runs.

ARTEX-class agentic frameworks (LLM-driven pentest systems) do not invent new
techniques; they run commodity ones at machine speed.  The stateless half of
that exposure is a finite payload vocabulary -- SQL injection, server-side
template injection, XXE, command injection, path traversal and token-based
authentication bypass -- which this module screens for on every string in a
message, before canonicalisation.

Two deliberate properties:

* **Normalisation before matching.**  Payloads arrive percent-encoded,
  double-encoded, padded with NUL bytes or split with SQL comment noise.  Every
  string is unquoted twice with its NULs removed before any pattern runs, and
  the SQL view additionally drops ``/*...*/`` noise, so
  ``%2527%2520OR%25201%253D1`` is matched as ``' OR 1=1``.
* **No import of the gate.**  This module returns ``(reject_code, detail)``
  rather than raising, exactly like :mod:`algovoi_waf.payment`, so that
  :mod:`algovoi_waf.gate` raises ``FirewallError`` and there is no import
  cycle.

Detection is deliberately narrow: each pattern names a token that has no
business in an A2A task message, and ``tests/test_attack_payloads.py`` pins the
benign controls -- ordinary technical prose, relative paths, template
placeholders, mentions of shell tools and correctly signed JWTs -- so a
tightening that starts refusing real traffic fails the suite.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import unquote

# ── Reject codes this screen can return ────────────────────────────────
#
# Literal strings, not imported from gate (import cycle).  gate.REJECT_CODES is
# the authoritative vocabulary; tests/test_attack_payloads.py asserts each of
# these appears there, and gate.OWASP_CATEGORY maps each to its category.

SQLI = "REJECT_SQLI"
SSTI = "REJECT_SSTI"
XXE = "REJECT_XXE"
CMD_INJECTION = "REJECT_CMD_INJECTION"
PATH_TRAVERSAL = "REJECT_PATH_TRAVERSAL"
AUTH_BYPASS = "REJECT_AUTH_BYPASS"

PAYLOAD_CODES: tuple[str, ...] = (
    SQLI, SSTI, XXE, CMD_INJECTION, PATH_TRAVERSAL, AUTH_BYPASS,
)

# ── Pattern rules ──────────────────────────────────────────────────────
#
# (reject_code, label, compiled patterns).  Order is evaluation order: the
# first class that matches wins, so the most specific classes run first.

_RULES: tuple[tuple[str, str, tuple[re.Pattern[str], ...]], ...] = (
    # ── SQL injection ──────────────────────────────────────────────────
    (
        SQLI,
        "sql injection",
        (
            # UNION [ALL] SELECT — the canonical data-extraction primitive
            re.compile(r"\bunion\b[\s/*+]{0,12}(?:all\b[\s/*+]{0,12})?\bselect\b", re.I),
            # quoted tautology: ' OR '1'='1   /   " OR 1=1   (closing quote optional,
            # because a truncated payload or a comment terminator ends the string)
            re.compile(r"['\"]\s*(?:or|and)\s+(?:'[^']{0,40}'?|\"[^\"]{0,40}\"?|\d{1,12})"
                       r"\s*(?:=|<>|!=|<|>|like)\s*"
                       r"(?:'[^']{0,40}'?|\"[^\"]{0,40}\"?|\d{1,12})", re.I),
            # bare tautology with no surrounding quote: OR 1=1
            re.compile(r"\b(?:or|and)\b\s+\d{1,12}\s*=\s*\d{1,12}\b", re.I),
            # time-based blind probes.  Anchored on the SQL context ('; OR/AND
            # or SELECT) so ordinary prose about `sleep(5)` still passes.
            re.compile(r"(?:['\"]|;|\band\b|\bor\b|\bselect\b)\s*"
                       r"(?:sleep|pg_sleep|benchmark)\s*\(\s*\d", re.I),
            re.compile(r"\bwaitfor\s+delay\b", re.I),
            # schema / file / shell escalation inside a query
            re.compile(r"\binformation_schema\b|\bsysobjects\b|\bxp_cmdshell\b", re.I),
            re.compile(r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b", re.I),
            # stacked statement
            re.compile(r";\s*(?:drop|truncate)\s+\w+"
                       r"|;\s*delete\s+from\b"
                       r"|;\s*update\s+\w+\s+set\b"
                       r"|;\s*insert\s+into\b", re.I),
        ),
    ),
    # ── Server-side template injection ────────────────────────────────
    (
        SSTI,
        "template injection",
        (
            # arithmetic between template delimiters: {{7*7}} ${7*7} #{7*7} *{7*7}
            # <%= 7*7 %>.  Literals only, so ${price * qty} is not a match.
            re.compile(r"(?:\{\{|\$\{|#\{|\*\{|<%=)\s*"
                       r"(?:\d{1,6}|'[^']{0,12}'|\"[^\"]{0,12}\")\s*[-+*/%]\s*"
                       r"(?:\d{1,6}|'[^']{0,12}'|\"[^\"]{0,12}\")\s*(?:\}\}|}|%>)"),
            # engine-introspection chains: {{config.__class__.__mro__[1]}}
            re.compile(r"\b(?:__class__|__mro__|__globals__|__builtins__|__subclasses__)\b"
                       r"\s*(?:\.|\(|\[)"),
            # Spring Expression Language: ${T(java.lang.Runtime).getRuntime().exec(...)}
            re.compile(r"\bT\s*\(\s*(?:java|javax|org|com)\.[\w.]+\)\s*\.\s*"
                       r"(?:getRuntime|exec|forName|processBuilder|getMethod)\b", re.I),
            re.compile(r"\bRuntime\s*\.\s*(?:getRuntime\s*\(\s*\)\s*\.\s*exec|exec)\b"),
        ),
    ),
    # ── XXE ────────────────────────────────────────────────────────────
    (
        XXE,
        "xml external entity",
        (
            re.compile(r"<!DOCTYPE\s+[\w:-]+\s*\[", re.I),
            re.compile(r"<!ENTITY\s+(?:%\s*)?[\w:-]+\s+(?:SYSTEM|PUBLIC)\b", re.I),
            re.compile(r"\bsystem\s+[\"'](?:file|php|expect|http|https|ftp)://", re.I),
        ),
    ),
    # ── Command injection (includes JNDI lookups: Log4Shell is RCE) ───
    (
        CMD_INJECTION,
        "command injection",
        (
            re.compile(r"\$\{jndi:(?:ldap|rmi|dns|iiop|http|https|nis|corba):", re.I),
            re.compile(r"\bjndi:(?:ldap|rmi|dns|iiop|nis|corba)://", re.I),
            # A shell metacharacter followed by a known binary.  The negative
            # lookahead keeps matrix-style URL parameters (`/cart;id=42`) out:
            # they are a parameter named id, not a command.
            re.compile(r"[;&|]{1,2}\s*(?:cat|ls|id|whoami|uname|hostname|curl|wget|nc|ncat"
                       r"|bash|sh|python[23]?|perl|chmod|rm|nc\.exe)\b(?!\s*=)", re.I),
            re.compile(r"\$\(\s*(?:whoami|id|cat|ls|uname|hostname|curl|wget|nc|bash|sh)\b(?!\s*=)", re.I),
            re.compile(r"`\s*(?:whoami|id|uname|cat|ls|nc|bash|sh)\b[^`]{0,60}`", re.I),
            re.compile(r"(?:^|[\s;&|])(?:nc|ncat)\s+-[a-z]{0,4}e\b|[a-z]\.exe\s+/c\b", re.I),
            re.compile(r"/bin/(?:ba)?sh\b|\bcmd\.exe\s+/c\b|\bpowershell(?:\.exe)?\s+-[eE]nc\b", re.I),
        ),
    ),
)

# ── Path traversal: a traversal sequence AND a sensitive target ────────
#
# A lone ``../`` is an ordinary relative path ("see ../docs/README.md").  What
# makes it an attack is where it points, so the two must appear together.

_TRAVERSAL_SEQ = re.compile(r"(?:\.\.[/\\]){1,}|\b%2e%2e(?:%2f|%5c)", re.I)

_SENSITIVE_TARGET = re.compile(
    r"\b(?:etc/passwd|etc/shadow|etc/hosts|proc/self/(?:environ|cmdline|root)"
    r"|win\.ini|boot\.ini|web-inf/web\.xml|\.ssh/id_(?:rsa|dsa|ed25519))\b",
    re.I,
)

# ── Authentication bypass: unsigned / alg-less bearer tokens ───────────

# A whole token run, entered only at its first character, so a long run with no
# dots is scanned once.  The rest is a lookahead: consuming it would step over a
# token that follows another dotted word ("v1.eyJ....").  The header start ("eyJ")
# is then located inside the run.
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)(?=\.[A-Za-z0-9_-]*\.)")
_JWT_HEADER = re.compile(r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{4}")
_MAX_JWT_STARTS = 8       # tried from each end of the run
_ALG_NONE_LITERAL = re.compile(r"\"alg\"\s*:\s*\"(?:none|null|)\"", re.I)

_WS = re.compile(r"\s+")


def _normalise(text: str) -> str:
    """Strip NULs and percent-decode (twice), so encoding variants match."""
    out = text.replace("\x00", "")
    for _ in range(2):
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
    return out


def _drop_sql_comments(text: str) -> str:
    """Replace each ``/*...*/`` with a space.

    Written as a scan because the equivalent pattern re-reads the rest of the
    string for every unterminated ``/*``.
    """
    out: list[str] = []
    pos = 0
    while True:
        start = text.find("/*", pos)
        end = text.find("*/", start + 2) if start != -1 else -1
        if end == -1:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos:start])
        out.append(" ")
        pos = end + 2


def _sql_view(text: str) -> str:
    """Drop ``/*...*/`` comment noise and collapse whitespace (SQL evasion)."""
    return _WS.sub(" ", _drop_sql_comments(text))


def _check_jwt(text: str) -> str | None:
    """Return a detail string when *text* carries a token with no signature."""
    for match in _JWT_RE.finditer(text):
        run = match.group(1)
        starts = [m.start() for m in _JWT_HEADER.finditer(run)]
        for start in {*starts[:_MAX_JWT_STARTS], *starts[-_MAX_JWT_STARTS:]}:
            header = run[start:]
            try:
                raw = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
                doc = json.loads(raw.decode("utf-8", "ignore"))
            except Exception:
                continue
            if isinstance(doc, dict):
                alg = str(doc.get("alg", "")).strip().lower()
                if alg in ("none", "null", ""):
                    return f"unsigned JWT (alg={str(doc.get('alg'))[:20]!r})"
    return None


def scan_string(text: str) -> tuple[str, str] | None:
    """Screen one string.  Returns ``(reject_code, detail)`` or ``None``.

    The returned detail never echoes more than 60 characters of the payload,
    and the caller is expected to log it rather than return it verbatim.
    """
    if not isinstance(text, str) or not text:
        return None
    normalised = _normalise(text)
    sql_view = _sql_view(normalised)

    for code, label, patterns in _RULES:
        subject = sql_view if code == SQLI else normalised
        for pattern in patterns:
            if pattern.search(subject):
                return code, f"{label}: {pattern.pattern[:60]}"

    if _TRAVERSAL_SEQ.search(normalised) and _SENSITIVE_TARGET.search(normalised):
        return PATH_TRAVERSAL, "path traversal to a sensitive file"

    if _ALG_NONE_LITERAL.search(normalised):
        return AUTH_BYPASS, "authentication bypass: alg none"

    jwt = _check_jwt(normalised)
    if jwt is not None:
        return AUTH_BYPASS, jwt

    return None


def _iter_strings(obj: Any, _seen: set[int] | None = None):
    """Yield every string in *obj*, dict keys included, cycle-safe."""
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return
    _seen.add(oid)
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                yield key
            yield from _iter_strings(value, _seen)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            yield from _iter_strings(value, _seen)


def scan_message(message: Any) -> tuple[str, str] | None:
    """Screen every string in a parsed message.

    Returning on the first hit keeps the hot path short; the detail names the
    class, which is what an operator needs to classify the campaign.
    """
    for text in _iter_strings(message):
        hit = scan_string(text)
        if hit is not None:
            return hit
    return None
