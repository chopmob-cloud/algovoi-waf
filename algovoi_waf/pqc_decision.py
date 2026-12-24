# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Hybrid-Signed Gate Decision Receipts.

Every ``gate_message`` call that returns allow or deny produces a
cryptographically bound decision receipt:

- **Ed25519** signature (classical half) over the decision context.
- **ML-DSA-65** signature (PQC half) over the same context.
- Both signatures AND-verified: a forgery must break both schemes.
- Context binds: ``waf-decision-v1|<profile_ref>|epoch=<N>|<sha256 of the
  decision fields>`` + the message digest.  The hashed decision fields are
  every other value ``encode()`` emits — decision, reject_code, caller,
  method, habitat and timestamp — so a receipt cannot be relabelled (a deny
  turned into an allow, a caller or method swapped) and cannot be replayed
  across profiles, eras, or messages.

I10 gate: refuses with ``PQCUnavailableError`` when the toolchain lacks
ML-DSA-65, matching ``pqc_profile`` discipline.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature

from algovoi_waf.pqc_profile import (
    FirewallProfilePQC,
    PQCUnavailableError,
    _require_pqc_available,
)

# Lazy imports for Bubble primitives (avoid circular imports at module level)
SignatureBundle = Any
BubCert = Any


def _decision_context(*, profile_ref: str, epoch: int, decision: bool,
                      reject_code: Optional[str], caller: str, method: str,
                      habitat: bytes, timestamp: int,
                      message_digest: bytes) -> bytes:
    """The exact bytes both signatures cover.

    Format: ``b"waf-decision-v1|<profile_ref>|epoch=<N>|"`` + hex SHA-256 of
    the canonical decision fields + ``message_digest``.

    The hashed document carries every field :meth:`GateDecisionReceipt.encode`
    emits besides those already in the prefix and the signatures themselves
    (decision, reject_code, caller, method, habitat, timestamp), so relabelling
    any of them invalidates both signature halves.  Serialisation is
    ``json.dumps(sort_keys=True, separators=(",", ":"))``, which is
    deterministic; ``ensure_ascii`` stays on so even a lone surrogate in a
    caller or method string encodes (as an escape) instead of raising.
    """
    import json

    fields_doc = {
        "decision": decision,
        "reject_code": reject_code,
        "caller": caller,
        "method": method,
        "habitat": habitat.hex(),
        "timestamp": timestamp,
    }
    canon = json.dumps(fields_doc, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("ascii")
    return (f"waf-decision-v1|{profile_ref}|epoch={epoch}|".encode("ascii")
            + hashlib.sha256(canon).hexdigest().encode("ascii")
            + message_digest)


def _get_sign_binding():
    """Lazy import of bubble sign_binding module."""
    try:
        import sign_binding
        return sign_binding
    except ImportError:
        return None


def _get_mldsa():
    """Lazy import of ML-DSA-65 primitives."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except ImportError:
        return None


@dataclass(frozen=True)
class GateDecisionReceipt:
    """Hybrid-signed decision receipt bound to profile, epoch, and message.

    Attributes:
        decision: True = allow, False = deny.
        reject_code: One of REJECT_CODES if denied, None if allowed.
        profile_ref: sha256:... content-addressed profile hash.
        caller: Authenticated principal (e.g., "merchant-123").
        method: A2A JSON-RPC method name.
        message_digest: SHA-256 of canonicalized message bytes.
        epoch: Current epoch from epoch_source.
        habitat: 32-byte chain habitat digest.
        classical_sig: Ed25519 signature over decision context.
        pqc_sig: ML-DSA-65 signature over same context.
        timestamp: Unix seconds (wall clock, for audit only).
    """

    decision: bool
    reject_code: Optional[str]
    profile_ref: str
    caller: str
    method: str
    message_digest: bytes
    epoch: int
    habitat: bytes
    classical_sig: bytes
    pqc_sig: bytes
    timestamp: int

    def _context(self) -> bytes:
        """The context string both signatures bind to.

        Format: ``waf-decision-v1|<profile_ref>|epoch=<N>|<fields digest>``
        + message_digest, where the fields digest covers decision, reject_code,
        caller, method, habitat and timestamp.  This binds every field
        ``encode()`` emits to the signature, so a receipt cannot be relabelled
        or replayed across profiles, eras, or messages.
        """
        return _decision_context(
            profile_ref=self.profile_ref,
            epoch=self.epoch,
            decision=self.decision,
            reject_code=self.reject_code,
            caller=self.caller,
            method=self.method,
            habitat=self.habitat,
            timestamp=self.timestamp,
            message_digest=self.message_digest,
        )

    def verify(self, profile: FirewallProfilePQC) -> bool:
        """Verify both signatures against the profile's public keys.

        AND-verification: both Ed25519 and ML-DSA-65 must pass.
        Returns True only if both signatures are valid.

        Only signature-level failures (a bad signature or a key of the wrong
        type) answer False; the ML-DSA toolchain check runs BEFORE either
        ``try`` so ``PQCUnavailableError`` propagates as the I10 refusal
        instead of being swallowed into a plain False.

        Raises:
            PQCUnavailableError: If ML-DSA-65 is not available (I10).
        """
        _require_pqc_available()
        mldsa = _get_mldsa()
        if mldsa is None:
            raise PQCUnavailableError("ML-DSA-65 not available")

        try:
            payload = self._context()
        except (AttributeError, TypeError, ValueError):
            return False
        classical_pk = profile.classical_public_key()
        pqc_pk = profile.pqc_public_key()

        if classical_pk is None or pqc_pk is None:
            return False

        # Ed25519 verification (classical half)
        try:
            classical_pk.verify(self.classical_sig, payload)
        except (InvalidSignature, ValueError, TypeError):
            return False

        # ML-DSA-65 verification (PQC half)
        try:
            pqc_pk.verify(self.pqc_sig, payload)
        except (InvalidSignature, ValueError, TypeError):
            return False

        return True

    def encode(self) -> bytes:
        """CBOR encoding for SCITT transparency registration.

        Returns a deterministic CBOR byte string suitable for inclusion
        in a SCITT statement payload.
        """
        import cbor2

        return cbor2.dumps({
            "decision": self.decision,
            "reject_code": self.reject_code,
            "profile_ref": self.profile_ref,
            "caller": self.caller,
            "method": self.method,
            "message_digest": self.message_digest.hex(),
            "epoch": self.epoch,
            "habitat": self.habitat.hex(),
            "classical_sig": self.classical_sig.hex(),
            "pqc_sig": self.pqc_sig.hex(),
            "timestamp": self.timestamp,
        })

    def cert_digest(self) -> bytes:
        """SHA-256 digest of the CBOR encoding (for transparency log keying)."""
        return hashlib.sha256(self.encode()).digest()


def sign_decision(
    *,
    decision: bool,
    reject_code: Optional[str],
    profile: FirewallProfilePQC,
    caller: str,
    method: str,
    message: dict[str, Any],
    timestamp: Optional[int] = None,
) -> GateDecisionReceipt:
    """Create a hybrid-signed decision receipt for a gate_message call.

    Args:
        decision: True = allow, False = deny.
        reject_code: One of REJECT_CODES if denied, None if allowed.
        profile: The PQC-extended firewall profile (signs with its keys).
        caller: Authenticated principal.
        method: A2A JSON-RPC method name.
        message: The canonicalized message dict (will be hashed).
        timestamp: Unix seconds (default: int(time.time())).

    Returns:
        A signed GateDecisionReceipt.

    Raises:
        PQCUnavailableError: If ML-DSA-65 is unavailable, or if the profile
            does not carry BOTH signing keys (hybrid receipts need both
            halves; the profile's own validation only requires one key for
            non-signing uses).
    """
    _require_pqc_available()

    if profile.signing_key_ed25519 is None or profile.signing_key_ml_dsa is None:
        raise PQCUnavailableError(
            "hybrid decision signing requires both an Ed25519 and an ML-DSA-65 "
            "signing key; this profile is missing one half")
    if not isinstance(caller, str) or not isinstance(method, str):
        raise ValueError(
            f"caller and method must be str, got {type(caller).__name__} and "
            f"{type(method).__name__}")

    # Hash the message with the gate's canonicalisation (module-level in gate.py)
    from algovoi_waf.gate import canonicalize_bytes

    message_digest = hashlib.sha256(canonicalize_bytes(message)).digest()

    # Build context
    from algovoi_waf.pqc_profile import profile_ref as pqc_profile_ref

    ref = pqc_profile_ref(profile)
    epoch = profile.epoch_source.current_epoch() if profile.epoch_source is not None else 0
    ts = timestamp if timestamp is not None else int(time.time())
    payload = _decision_context(
        profile_ref=ref,
        epoch=epoch,
        decision=decision,
        reject_code=reject_code,
        caller=caller,
        method=method,
        habitat=profile.habitat,
        timestamp=ts,
        message_digest=message_digest,
    )

    # Sign with Ed25519 (classical half)
    classical_sig = profile.signing_key_ed25519.sign(payload)

    # Sign with ML-DSA-65 (PQC half)
    pqc_sig = profile.signing_key_ml_dsa.sign(payload)

    return GateDecisionReceipt(
        decision=decision,
        reject_code=reject_code,
        profile_ref=ref,
        caller=caller,
        method=method,
        message_digest=message_digest,
        epoch=epoch,
        habitat=profile.habitat,
        classical_sig=classical_sig,
        pqc_sig=pqc_sig,
        timestamp=ts,
    )