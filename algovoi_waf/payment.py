"""x402 payment-binding checks for agentic / e-commerce payment flows.

This is the WAF's payment core.  It binds an attached payment *authorization*
to the action a task actually declares — statelessly.  It does NOT settle,
verify signatures, or touch a chain: that is the facilitator's job.  The WAF's
job is to stop a payment authorization from being used for something other than
what it authorizes.

Three failure modes, each a stable reject code:

  * ``REJECT_UNVERIFIED_PAYMENT`` — a payment reference is required but absent,
    or present but structurally incomplete (missing scheme/network/payTo/asset/
    amount).  You cannot authorize what you cannot describe.  Also raised when
    the message carries more than one reference (or more than one demand), or
    when a demand is required/declared but incomplete: ambiguity is refused,
    never resolved by picking the first match.
  * ``REJECT_PAYMENT_EXPIRED`` — the reference's ``issuedAt`` is older than
    ``max_age_seconds`` (replay of a stale authorization).
  * ``REJECT_PAYMENT_MISMATCH`` — the reference is bound to different terms than
    the task demands: wrong ``payTo`` (merchant swap), wrong ``network``/``asset``,
    or an amount that does not cover the demand (a $1 auth settling a $1000 cart).
    A demand's ``scheme`` must match too when it declares one, and so must
    ``resource`` when both sides declare it: an authorization for one resource
    does not pay for another at the same price.

OWASP: API3:2023 Broken Object Property Level Authorization and LLM06:2025
Excessive Agency — an agent must not exceed the authority it was granted.

The x402 "exact" payment-requirements shape used across the estate:
``{scheme, network, maxAmountRequired, payTo, asset, resource}`` (amounts are
micro-unit strings).  A payment reference carries the same fields plus an
integer ``issuedAt`` (epoch seconds).
"""

from __future__ import annotations

from typing import Any

# Fields a payment reference must carry to be considered describable.
_REQUIRED_REF_FIELDS: tuple[str, ...] = (
    "scheme", "network", "maxAmountRequired", "payTo", "asset",
)

# Fields a declared demand must carry for a reference to be bound against it.
_REQUIRED_REQ_FIELDS: tuple[str, ...] = (
    "payTo", "network", "asset", "maxAmountRequired",
)

# Every term that is read here or settled downstream, by case-folded name.
_TERM_NAMES: dict[str, str] = {
    name.casefold(): name
    for name in ("scheme", "network", "maxAmountRequired", "payTo", "asset",
                 "resource", "issuedAt", "payer")
}

# Amounts are micro-unit decimal strings.  40 ASCII digits is far past any real
# amount and well under CPython's int()-from-string digit limit, so a hostile
# string can neither raise in int() nor force quadratic big-int parsing.
_MAX_AMOUNT_DIGITS = 40


class PaymentResult:
    """Outcome of a payment-binding check.

    Truthy ``ok`` means bound-and-fresh.  On failure, ``code`` is a stable
    reject code and ``reason`` explains it.
    """

    __slots__ = ("ok", "code", "reason")

    def __init__(self, ok: bool = True, code: str = "", reason: str = "") -> None:
        self.ok = ok
        self.code = code
        self.reason = reason

    def __bool__(self) -> bool:
        return self.ok


def find_fields(obj: Any, field: str) -> list[Any]:
    """Return every value stored under key *field* anywhere in *obj*.

    Keys match without regard to case, as they do in Go and .NET agents: a
    reference spelled ``X402PAYMENTREF`` is one the agent may settle, so it must
    be one this check sees.

    Depth-first, cycle-safe.  An empty list means absent.  Validation paths
    use this to detect ambiguity instead of silently taking the first match.
    """
    found: list[Any] = []
    seen: set[int] = set()
    wanted = field.casefold()

    def _walk(o: Any) -> None:
        oid = id(o)
        if oid in seen:
            return
        seen.add(oid)
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str) and k.casefold() == wanted:
                    found.append(v)
                _walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                _walk(v)

    _walk(obj)
    return found


def find_field(obj: Any, field: str) -> Any:
    """Return the first value stored under key *field* anywhere in *obj*.

    Depth-first, cycle-safe.  Returns ``None`` if absent.  Non-validating
    callers use this; :func:`check_payment` itself refuses duplicates.
    """
    values = find_fields(obj, field)
    return values[0] if values else None


def _misspelt(terms: dict[str, Any]) -> str | None:
    """A payment term whose key differs from its real name only by case, or None."""
    for key in terms:
        if isinstance(key, str) and _TERM_NAMES.get(key.casefold(), key) != key:
            return key
    return None


def _as_int(value: Any) -> int | None:
    """Parse a micro-unit amount (string or int) to int, or None if malformed.

    Only ASCII decimal digits are accepted: ``str.isdigit()`` alone admits
    superscripts (``"²"``), Arabic-Indic digits and other non-ASCII numerics
    that ``int()`` then rejects with ValueError.  The digit count is bounded
    so a very long string cannot hit CPython's integer-string conversion limit
    or burn time parsing an absurd big integer.
    """
    if isinstance(value, bool):        # bool is an int subclass — reject it
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.isascii() and s.isdigit() and len(s) <= _MAX_AMOUNT_DIGITS:
            return int(s)
    return None


def check_payment(
    message: dict[str, Any],
    *,
    require: bool = True,
    max_age_seconds: int = 300,
    clock_skew_seconds: int = 60,
    ref_field: str = "x402PaymentRef",
    requirements_field: str = "paymentRequirements",
    now: float | None = None,
) -> PaymentResult:
    """Validate the payment binding in *message*.

    If ``require`` is True a reference — and the demand it is bound to — must
    be present.  Whenever a reference IS present it is fully validated
    regardless of ``require`` — a malformed or mismatched authorization must
    never pass, even on a method that does not strictly demand one.

    A message carrying more than one reference, or more than one demand, is
    refused as ambiguous.  A demand that is present but does not name every
    binding field (payTo, network, asset, maxAmountRequired) is refused rather
    than treated as an empty comparison: an incomplete demand must not switch
    the binding off.

    Expiry is only checked when ``now`` is supplied (keeps the core
    deterministic for callers that do not track time).
    """
    refs = find_fields(message, ref_field)
    if len(refs) > 1:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"ambiguous: {len(refs)} '{ref_field}' values present")
    ref = refs[0] if refs else None

    # 1. Presence — an absent reference is allowed only when not required,
    # but a PRESENT malformed one is refused regardless (a broken
    # authorization must never pass just because the method does not demand
    # one).
    if ref is None:
        if require:
            return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                                 f"no payment reference in '{ref_field}'")
        return PaymentResult()
    if not isinstance(ref, dict):
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"malformed payment reference in '{ref_field}': not an object")

    odd = _misspelt(ref)
    if odd is not None:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"ambiguous payment term {odd!r} in '{ref_field}'")

    # 2. Structural completeness — you cannot authorize what you cannot describe
    missing = [f for f in _REQUIRED_REF_FIELDS if not ref.get(f)]
    if missing:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"incomplete payment reference: missing {', '.join(missing)}")

    ref_amount = _as_int(ref.get("maxAmountRequired"))
    if ref_amount is None or ref_amount <= 0:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"unparseable payment amount: {ref.get('maxAmountRequired')!r}")

    # 3. Freshness (only when the caller supplies a clock)
    if now is not None and max_age_seconds > 0:
        issued = ref.get("issuedAt")
        issued_i = _as_int(issued)
        if issued_i is None:
            return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                                 f"missing/invalid issuedAt: {issued!r}")
        age = now - issued_i
        if age > max_age_seconds:
            return PaymentResult(False, "REJECT_PAYMENT_EXPIRED",
                                 f"payment age {int(age)}s > {max_age_seconds}s")
        # Future-dated beyond clock skew: a pre-signed authorization staged for
        # later replay.  Tolerate honest skew, reject the rest.
        if age < -clock_skew_seconds:
            return PaymentResult(False, "REJECT_PAYMENT_EXPIRED",
                                 f"future-dated payment: issuedAt {int(-age)}s ahead of now")

    # 4. Binding — the reference must match the terms the task demands
    reqs = find_fields(message, requirements_field)
    if len(reqs) > 1:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"ambiguous: {len(reqs)} '{requirements_field}' values present")
    req = reqs[0] if reqs else None
    if req is not None and not isinstance(req, dict):
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"malformed '{requirements_field}': not an object")
    if req is None:
        if require:
            return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                                 f"no payment requirements in '{requirements_field}' "
                                 f"to bind the reference against")
        return PaymentResult()

    odd = _misspelt(req)
    if odd is not None:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"ambiguous payment term {odd!r} in '{requirements_field}'")

    missing_req = [f for f in _REQUIRED_REQ_FIELDS if not req.get(f)]
    if missing_req:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"incomplete payment requirements: missing {', '.join(missing_req)}")
    req_amount = _as_int(req.get("maxAmountRequired"))
    if req_amount is None or req_amount <= 0:
        return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                             f"unparseable demanded amount: {req.get('maxAmountRequired')!r}")

    for f in ("payTo", "network", "asset"):
        want = req.get(f)
        if ref.get(f) != want:
            return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                                 f"{f} mismatch: authorized {ref.get(f)!r}, demanded {want!r}")
    # Optional in a demand, so binding only when it declares them.
    if req.get("scheme") and str(ref.get("scheme")).lower() != str(req["scheme"]).lower():
        return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                             f"scheme mismatch: authorized {ref.get('scheme')!r}, "
                             f"demanded {req['scheme']!r}")
    if req.get("resource") and ref.get("resource") and ref["resource"] != req["resource"]:
        return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                             f"resource mismatch: authorized {ref['resource']!r}, "
                             f"demanded {req['resource']!r}")
    scheme = str(ref.get("scheme", "")).lower()
    if scheme == "exact" and ref_amount != req_amount:
        return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                             f"exact-scheme amount mismatch: authorized {ref_amount}, demanded {req_amount}")
    if ref_amount < req_amount:
        return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                             f"under-authorized: {ref_amount} < demanded {req_amount}")

    return PaymentResult()
