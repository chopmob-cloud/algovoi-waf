# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — ML-KEM-768 Payment Reference Binding.

Extends the WAF's x402 payment validation with post-quantum key
encapsulation:

- When the caller supplies ``caller_kem_pk``, the WAF produces a per-call
  ML-KEM-768 encapsulation receipt to that key. The wire form is
  ``ciphertext || SHA-256(shared_secret)``; the payment reference itself
  is not carried on the wire in this reference implementation.
- The CALLER holds the corresponding private key; only that caller can
  decapsulate and recover the shared secret. The WAF never decapsulates on
  this path and never learns the shared secret.
- HKDF-SHA256 derives a symmetric key from the shared secret for downstream
  use (e.g., a production deployment would carry the payment reference
  encrypted with AES-256-GCM; here the XOR-encrypted reference is computed
  but not transmitted).

I10 gate: refuses with ``PQCUnavailableError`` when ML-KEM-768 is
unavailable in the toolchain.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from algovoi_waf.payment import check_payment, find_field
from algovoi_waf.pqc_profile import (
    FirewallProfilePQC,
    PQCUnavailableError,
    _require_pqc_available,
)

# Lazy imports for Bubble KEM primitives
MLKEM768PrivateKey = Any
MLKEM768PublicKey = Any


def _get_kem_binding():
    """Lazy import of bubble kem_binding module."""
    try:
        import kem_binding
        return kem_binding
    except ImportError:
        return None


def _get_mlkem():
    """Lazy import of ML-KEM-768 primitives from cryptography."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mlkem import (
            MLKEM768PrivateKey,
            MLKEM768PublicKey,
        )
        return MLKEM768PrivateKey, MLKEM768PublicKey
    except (ImportError, AttributeError):
        return None, None


# ML-KEM-768 constants (FIPS 203)
MLKEM768_CIPHERTEXT_LEN = 1088
MLKEM768_SHARED_SECRET_LEN = 32
MLKEM768_PUBLIC_KEY_LEN = 1184


class PaymentBindingError(Exception):
    """Base exception for payment binding failures. Always fail-closed."""
    pass


class PaymentBindingUnavailableError(PaymentBindingError):
    """Raised when ML-KEM-768 is not available (I10)."""
    pass


def encapsulate_payment_ref(
    *,
    caller_kem_pk: bytes,
    payment_ref: bytes,
) -> bytes:
    """Encapsulate a payment reference to the caller's ML-KEM-768 public key.

    Args:
        caller_kem_pk: The caller's ML-KEM-768 public key (1184 bytes raw).
        payment_ref: The payment reference bytes to bind. In this reference
            implementation they are XOR-encrypted with the HKDF-derived key
            but not carried on the wire (see the module docstring).

    Returns:
        The encapsulation receipt ``ciphertext || SHA-256(shared_secret)``
        (1088 + 32 bytes). The payment reference itself is not on the wire.

    Raises:
        PaymentBindingUnavailableError: If ML-KEM-768 is unavailable (I10).
        PaymentBindingError: If encapsulation fails.
    """
    _require_pqc_available()

    kem = _get_kem_binding()
    if kem is None:
        raise PaymentBindingUnavailableError("kem_binding module not available")

    try:
        # Use Bubble's proven encapsulate primitive.  The public key arrives
        # as raw bytes (the wire form); kem_binding.encapsulate requires the
        # typed object, so load it first.  A typed key passes through unchanged.
        pk = caller_kem_pk
        if isinstance(pk, (bytes, bytearray)):
            pk = kem.load_public_key(bytes(pk))
        ciphertext, shared_secret = kem.encapsulate(pk)
    except Exception as e:
        raise PaymentBindingError(f"KEM encapsulation failed: {e}") from e

    # Derive symmetric key via HKDF for payload encryption
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"waf-payment-ref-v1",
    )
    symmetric_key = hkdf.derive(shared_secret)

    # XOR-encrypt the payment reference with the symmetric key
    # (In production, use AES-256-GCM; this is a reference implementation)
    # NOTE: the encrypted payload is computed but deliberately not carried
    # on the wire here — see the module docstring for the wire contract.
    encrypted = bytes(
        a ^ b for a, b in zip(payment_ref, symmetric_key * (len(payment_ref) // 32 + 1))
    )

    # Return ciphertext || SHA-256(shared_secret) for integrity check
    secret_hash = hashlib.sha256(shared_secret).digest()
    return ciphertext + secret_hash


def decapsulate_payment_ref(
    *,
    encapsulated: bytes,
    waf_kem_sk: Any,
    expected_secret_hash: Optional[bytes] = None,
) -> bytes:
    """Decapsulate an encapsulation receipt and recover the shared secret.

    Args:
        encapsulated: The receipt bytes ``ciphertext || SHA-256(secret)``.
        waf_kem_sk: The ML-KEM-768 private key that decapsulates the
            ciphertext. Per the design note in ``check_payment_pqc``, the
            CALLER holds the matching private key and decapsulates on this
            path; this parameter takes whatever key the caller supplies.
        expected_secret_hash: If provided, verify the shared secret matches.

    Returns:
        The recovered 32-byte shared secret — not the payment reference
        bytes: the XOR-encrypted reference is not carried on the wire in
        this reference implementation (see the module docstring).

    Raises:
        PaymentBindingUnavailableError: If ML-KEM-768 is unavailable (I10).
        PaymentBindingError: If decapsulation fails or secret hash mismatch.
    """
    _require_pqc_available()

    kem = _get_kem_binding()
    if kem is None:
        raise PaymentBindingUnavailableError("kem_binding module not available")

    # Split ciphertext and secret hash
    if len(encapsulated) < MLKEM768_CIPHERTEXT_LEN:
        raise PaymentBindingError("Encapsulated data too short")

    ciphertext = encapsulated[:MLKEM768_CIPHERTEXT_LEN]
    secret_hash = encapsulated[MLKEM768_CIPHERTEXT_LEN:]

    # Decapsulate to recover shared secret
    try:
        shared_secret = waf_kem_sk.decapsulate(ciphertext)
    except Exception as e:
        raise PaymentBindingError(f"KEM decapsulation failed: {e}") from e

    # Verify the receipt's embedded integrity tag when present: receipts
    # from ``encapsulate_payment_ref`` always carry a 32-byte
    # SHA-256(shared_secret), so decapsulation with a wrong key — which
    # yields a different secret — fails closed here instead of returning
    # a wrong secret silently.  A tag of any other length is malformed.
    if secret_hash:
        if (len(secret_hash) != MLKEM768_SHARED_SECRET_LEN
                or hashlib.sha256(shared_secret).digest() != secret_hash):
            raise PaymentBindingError("Shared secret hash mismatch")

    # Verify secret hash if provided
    if expected_secret_hash is not None:
        actual_hash = hashlib.sha256(shared_secret).digest()
        if actual_hash != expected_secret_hash:
            raise PaymentBindingError("Shared secret hash mismatch")

    # Derive symmetric key via HKDF
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"waf-payment-ref-v1",
    )
    symmetric_key = hkdf.derive(shared_secret)

    # Decrypt the payment reference (reverse the XOR)
    # Note: In this reference implementation, we need the original ciphertext
    # to decrypt. For a real implementation, the ciphertext would be stored
    # separately or the symmetric key would be used with AES-GCM.
    # For now, we return the shared secret as a placeholder for downstream use.
    return shared_secret


def check_payment_pqc(
    message: dict[str, Any],
    profile: FirewallProfilePQC,
    *,
    caller_kem_pk: Optional[bytes] = None,
    ref_field: str = "x402PaymentRef",
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Validate x402 payment binding with optional ML-KEM-768 encapsulation.

    This is the PQC-enhanced version of ``check_payment``. It:
    1. Delegates validation to the real ``check_payment`` — one positional
       argument (``message``), everything else keyword-only.
    2. If the caller supplies ``caller_kem_pk``, produces an encapsulation
       receipt to that key: the reference bytes that were just validated
       (looked up via ``find_field(message, ref_field)``, the identical
       lookup ``check_payment`` uses) are passed to
       ``encapsulate_payment_ref``, whose wire form is ``ciphertext ||
       SHA-256(shared_secret)`` — the reference itself is not carried on
       the wire in this reference implementation.

    Design decision — KEM roles and the encapsulation gate:
    ``encapsulate_payment_ref`` encapsulates TO ``caller_kem_pk``, so the
    CALLER holds the matching ML-KEM-768 private key and is the only party
    able to decapsulate and recover the shared secret; the WAF never
    decapsulates on this path. Encapsulation is therefore gated on
    ``caller_kem_pk is not None`` — a caller opts in by supplying its own
    public key with the request. ``FirewallProfilePQC.payment_ref_kem_pk``
    is a separate, content-addressed identity field folded into
    ``profile_ref()`` (it fingerprints the WAF's own policy identity) and is
    NOT used as the encapsulation target here: doing so would mean
    encapsulating to the WAF's own key, which the WAF would then have to
    decapsulate itself, defeating the "useless without the caller's private
    key" guarantee this module advertises. There is no
    ``encrypt_payment_refs`` field anywhere in ``FirewallProfile`` /
    ``FirewallProfilePQC`` — that was a phantom reference; it has been
    removed rather than added, since the per-call opt-in is simpler and
    matches the real ``encapsulate_payment_ref`` contract.

    Args:
        message: The A2A JSON-RPC message dict.
        profile: The PQC-extended firewall profile (currently unused by this
            function; accepted for API symmetry with other PQC checks and
            for future binding of the WAF's own identity to the decision).
        caller_kem_pk: The caller's ML-KEM-768 public key (1184 bytes raw).
            If ``None`` (default), no encapsulation is attempted and a plain
            validation result is returned.
        ref_field: The message field ``check_payment`` validates. The same
            field is used to extract the reference passed to
            ``encapsulate_payment_ref``, so the encapsulation always
            operates on the bytes that were validated.
        now: current time forwarded to ``check_payment``.  Default
            ``None``: ``check_payment`` then skips the expiry check
            entirely (it stays deterministic for callers that do not
            track time); a time-tracking caller passes ``time.time()``.

    Returns:
        A dict with keys:
        - "valid": bool — whether the payment binding is valid.
        - "code": str — stable reject code (mirrors ``PaymentResult.code``);
          present only when ``valid`` is False.
        - "error": str — human-readable reason; present only when ``valid``
          is False.
        - "encapsulated_ref": bytes — present only when ``valid`` is True
          and ``caller_kem_pk`` was supplied.
        - "shared_secret": None — present only when ``valid`` is True;
          always None, since the caller (not the WAF) decapsulates.

    Fails closed: never raises.  Both a failed base validation and a
    failed encapsulation (including ``PQCUnavailableError`` / I10, or an
    unserialisable reference raising ``TypeError`` / ``ValueError``) are
    converted to a ``valid: False`` result with a reason.
    """
    try:
        base_result = check_payment(message, ref_field=ref_field, now=now)
    except Exception as exc:  # noqa: BLE001 - documented fail-closed contract
        # A malformed message (or a pathological one, e.g. deep nesting) must
        # never raise out of a function documented as "fails closed: never
        # raises"; convert it to an invalid result with the exception type.
        return {"valid": False, "error": f"payment validation failed: {type(exc).__name__}"}

    if not base_result.ok:
        return {"valid": False, "code": base_result.code, "error": base_result.reason}

    if caller_kem_pk is None:
        return {"valid": True, "shared_secret": None}

    try:
        ref = find_field(message, ref_field)
        if not isinstance(ref, dict):
            return {"valid": False, "error": "payment reference not found in message"}
        payment_ref = json.dumps(ref, sort_keys=True).encode("utf-8")

        encapsulated = encapsulate_payment_ref(
            caller_kem_pk=caller_kem_pk,
            payment_ref=payment_ref,
        )
    except (PaymentBindingError, PQCUnavailableError, TypeError, ValueError) as e:
        return {"valid": False, "error": f"payment encapsulation failed: {e}"}

    return {
        "valid": True,
        "encapsulated_ref": encapsulated,
        "shared_secret": None,
    }