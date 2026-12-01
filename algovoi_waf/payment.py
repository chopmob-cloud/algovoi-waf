"""x402 payment-binding checks for agentic / e-commerce payment flows.

This is the WAF's payment core.  It binds an attached payment *authorization*
to the action a task actually declares — statelessly.  It does NOT settle,
verify signatures, or touch a chain: that is the facilitator's job.  The WAF's
job is to stop a payment authorization from being used for something other than
what it authorizes.

Three failure modes, each a stable reject code:

  * ``REJECT_UNVERIFIED_PAYMENT`` — a payment reference is required but absent,
    or present but structurally incomplete (missing scheme/network/payTo/asset/
    amount).  You cannot authorize what you cannot describe.
  * ``REJECT_PAYMENT_EXPIRED`` — the reference's ``issuedAt`` is older than
    ``max_age_seconds`` (replay of a stale authorization).
  * ``REJECT_PAYMENT_MISMATCH`` — the reference is bound to different terms than
    the task demands: wrong ``payTo`` (merchant swap), wrong ``network``/``asset``,
    or an amount that does not cover the demand (a $1 auth settling a $1000 cart).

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


def find_field(obj: Any, field: str) -> Any:
    """Return the first value stored under key *field* anywhere in *obj*.

    Depth-first, cycle-safe.  Returns ``None`` if absent.
    """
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
                found = _walk(v)
                if found is not None:
                    return found
        elif isinstance(o, (list, tuple)):
            for v in o:
                found = _walk(v)
                if found is not None:
                    return found
        return None

    return _walk(obj)


def _as_int(value: Any) -> int | None:
    """Parse a micro-unit amount (string or int) to int, or None if malformed."""
    if isinstance(value, bool):        # bool is an int subclass — reject it
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit():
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

    If ``require`` is True a reference must be present.  Whenever a reference IS
    present it is fully validated regardless of ``require`` — a malformed or
    mismatched authorization must never pass, even on a method that does not
    strictly demand one.

    Expiry is only checked when ``now`` is supplied (keeps the core
    deterministic for callers that do not track time).
    """
    ref = find_field(message, ref_field)

    # 1. Presence
    if not isinstance(ref, dict):
        if require:
            return PaymentResult(False, "REJECT_UNVERIFIED_PAYMENT",
                                 f"no payment reference in '{ref_field}'")
        return PaymentResult()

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
    req = find_field(message, requirements_field)
    if isinstance(req, dict):
        for f in ("payTo", "network", "asset"):
            want = req.get(f)
            if want is not None and ref.get(f) != want:
                return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                                     f"{f} mismatch: authorized {ref.get(f)!r}, demanded {want!r}")
        req_amount = _as_int(req.get("maxAmountRequired"))
        if req_amount is not None:
            scheme = str(ref.get("scheme", "")).lower()
            if scheme == "exact" and ref_amount != req_amount:
                return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                                     f"exact-scheme amount mismatch: authorized {ref_amount}, demanded {req_amount}")
            if ref_amount < req_amount:
                return PaymentResult(False, "REJECT_PAYMENT_MISMATCH",
                                     f"under-authorized: {ref_amount} < demanded {req_amount}")

    return PaymentResult()
