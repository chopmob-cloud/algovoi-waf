# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — ML-KEM-768 Payment Encapsulation.

Payment references are encapsulated to the caller's ML-KEM-768 public key.
The shared secret is used as an AEAD key (HKDF-SHA256 -> AES-256-GCM) to
encrypt the payment reference; only the KEM ciphertext and the AEAD blob
ever leave this module.  A logged or intercepted reference is useless
without the caller's private key.
Composes with the existing ``check_payment`` for structure, freshness, and
binding checks before encapsulation.

Mutation guards:
- Decapsulation guard: replace KEM private key -> decapsulation fails
- Binding check: mutate payTo -> REJECT_PAYMENT_MISMATCH still fires
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Optional

from algovoi_waf.payment import PaymentResult, check_payment, find_field

_AEAD_INFO = b"algovoi-payment-ref-v1"
_NONCE_LEN = 12


def _derive_aead_key(shared_secret: bytes) -> bytes:
    """HKDF-SHA256 the KEM shared secret into a 32-byte AES key."""
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_AEAD_INFO)
    return hkdf.derive(shared_secret)


def _encrypt_ref(ref: dict[str, Any], shared_secret: bytes) -> bytes:
    """AEAD-encrypt a payment reference under the shared secret.

    Returns nonce (12 bytes) || AES-256-GCM ciphertext.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_aead_key(shared_secret)
    nonce = os.urandom(_NONCE_LEN)
    aead = AESGCM(key)
    plaintext = json.dumps(ref, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ct = aead.encrypt(nonce, plaintext, None)
    return nonce + ct


def _decrypt_ref(encrypted: bytes, shared_secret: bytes) -> dict[str, Any]:
    """AEAD-decrypt a payment reference.  Raises on any failure (fail-closed)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(encrypted) < _NONCE_LEN + 16:  # nonce + GCM tag minimum
        raise ValueError("encrypted payment ref too short")
    key = _derive_aead_key(shared_secret)
    nonce, ct = encrypted[:_NONCE_LEN], encrypted[_NONCE_LEN:]
    aead = AESGCM(key)
    plaintext = aead.decrypt(nonce, ct, None)
    return json.loads(plaintext)


@dataclass(frozen=True)
class EncapsulatedPaymentRef:
    """A payment reference encapsulated to a caller's ML-KEM-768 key.

    Carries ONLY the KEM ciphertext (1088 bytes) and the AEAD-encrypted
    reference blob.  The plaintext reference and the shared secret are
    never fields on this object — they exist only transiently inside
    ``decapsulated_ref``.  An instance that travels anywhere (logged,
    cached, serialised) carries no recoverable plaintext.
    """

    kem_ciphertext: bytes        # 1088 bytes (FIPS 203 ML-KEM-768)
    encrypted_ref: bytes         # nonce (12) || AES-256-GCM(ref JSON)

    def enc_ref_hash(self) -> str:
        """Stable hex digest of the ciphertext, for logs/audit."""
        return hashlib.sha256(self.kem_ciphertext).hexdigest()

    def decapsulated_ref(self, private_key: Any) -> dict[str, Any]:
        """Decrypt the original reference using the caller's private key.

        Raises on any failure (fail-closed): wrong key, tampered blob,
        or KEM error all produce an exception, never a plaintext leak.
        """
        from kem_binding import decapsulate as _decap

        secret = _decap(private_key, self.kem_ciphertext)
        return _decrypt_ref(self.encrypted_ref, secret)


@dataclass(frozen=True)
class PQCPaymentResult:
    """Outcome of a PQC payment check.

    Truthy ``ok`` means the payment reference is bound, fresh, and
    (optionally) encapsulated.  On failure, ``code`` is a stable reject code.
    """

    ok: bool
    code: str
    reason: str
    encapsulated: Optional[EncapsulatedPaymentRef] = None

    def __bool__(self) -> bool:
        return self.ok


def check_payment_pqc(
    message: dict[str, Any],
    profile: Any,
    *,
    caller_kem_pk: Any,
    encrypt_payment_refs: bool = True,
    now: float | None = None,
) -> PQCPaymentResult:
    """Validate and optionally encapsulate the payment binding in *message*.

    Flow:
    1. Call existing ``check_payment`` for structure, freshness, and binding.
    2. If the check passes and ``encrypt_payment_refs`` is True, encapsulate
       the payment reference to ``caller_kem_pk`` via ML-KEM-768.
    3. Return a ``PQCPaymentResult`` carrying the encapsulated reference
       (or None if encryption was disabled or no ref was present).

    Args:
        message: The parsed A2A JSON-RPC message.
        profile: FirewallProfilePQC (provides payment_ref_field, etc.).
        caller_kem_pk: The caller's ML-KEM-768 public key object.
        encrypt_payment_refs: If True, encapsulate the ref when present.
        now: Epoch seconds for freshness checks (None = skip expiry).

    Returns:
        PQCPaymentResult with ok=True and optionally an encapsulated ref.
    """
    # 1. Structure, freshness, binding — delegated to the proven core
    ref_field = getattr(profile, "payment_ref_field", "x402PaymentRef")
    req_field = getattr(profile, "payment_requirements_field", "paymentRequirements")
    require = getattr(profile, "require_payment_reference", False)
    max_age = getattr(profile, "max_payment_age_seconds", 300)
    skew = getattr(profile, "payment_clock_skew_seconds", 60)

    base_result = check_payment(
        message,
        require=require,
        max_age_seconds=max_age,
        clock_skew_seconds=skew,
        ref_field=ref_field,
        requirements_field=req_field,
        now=now,
    )

    if not base_result.ok:
        return PQCPaymentResult(
            ok=False,
            code=base_result.code,
            reason=base_result.reason,
        )

    # 2. Encapsulation — only when a ref is present and encryption is on
    enc = None
    if encrypt_payment_refs:
        ref = find_field(message, ref_field)
        if isinstance(ref, dict):
            from kem_binding import encapsulate as _encap

            try:
                ciphertext, shared_secret = _encap(caller_kem_pk)
            except Exception as exc:
                # Fail-closed: any KEM error is a refusal
                return PQCPaymentResult(
                    ok=False,
                    code="REJECT_UNVERIFIED_PAYMENT",
                    reason=f"KEM encapsulation failed: {exc}",
                )

            enc = EncapsulatedPaymentRef(
                kem_ciphertext=ciphertext,
                encrypted_ref=_encrypt_ref(ref, shared_secret),
            )

    return PQCPaymentResult(ok=True, code="", reason="", encapsulated=enc)


def decapsulate_payment_ref(
    encapsulated: EncapsulatedPaymentRef,
    private_key: Any,
) -> dict[str, Any]:
    """Convenience: decrypt an encapsulated payment reference.

    Raises KemDecapsulationError on any failure (fail-closed).
    """
    return encapsulated.decapsulated_ref(private_key)
