# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Hybrid-Signed Gate Decision Receipts.

Every ``gate_message`` call that returns allow or deny produces a
cryptographically bound decision receipt:

- **Ed25519** signature (classical half) over the decision context.
- **ML-DSA-65** signature (PQC half) over the same context.
- Both signatures AND-verified: a forgery must break both schemes.
- Context binds: ``waf-decision-v1|<profile_ref>|epoch=<N>`` plus the
  message digest, so a receipt cannot be replayed across profiles, eras,
  or messages.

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

        Format: ``waf-decision-v1|<profile_ref>|epoch=<N>`` + message_digest.
        This ensures a signature cannot be replayed across profiles, eras,
        or messages.
        """
        ctx = f"waf-decision-v1|{self.profile_ref}|epoch={self.epoch}".encode()
        return ctx + self.message_digest

    def verify(self, profile: FirewallProfilePQC) -> bool:
        """Verify both signatures against the profile's public keys.

        AND-verification: both Ed25519 and ML-DSA-65 must pass.
        Returns True only if both signatures are valid.

        Raises:
            PQCUnavailableError: If ML-DSA-65 is not available (I10).
        """
        _require_pqc_available()

        payload = self._context()
        classical_pk = profile.classical_public_key()
        pqc_pk = profile.pqc_public_key()

        if classical_pk is None or pqc_pk is None:
            return False

        # Ed25519 verification (classical half)
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )
            from cryptography.exceptions import InvalidSignature

            classical_pk.verify(self.classical_sig, payload)
        except (InvalidSignature, Exception):
            return False

        # ML-DSA-65 verification (PQC half)
        try:
            mldsa = _get_mldsa()
            if mldsa is None:
                raise PQCUnavailableError("ML-DSA-65 not available")
            pqc_pk.verify(self.pqc_sig, payload)
        except (InvalidSignature, Exception):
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
        PQCUnavailableError: If ML-DSA-65 or Ed25519 keys are missing (I10).
    """
    _require_pqc_available()

    # Hash the message with the gate's canonicalisation (module-level in gate.py)
    from algovoi_waf.gate import canonicalize_bytes

    message_digest = hashlib.sha256(canonicalize_bytes(message)).digest()

    # Build context
    from algovoi_waf.pqc_profile import profile_ref as pqc_profile_ref

    ref = pqc_profile_ref(profile)
    epoch = profile.epoch_source.current_epoch() if profile.epoch_source is not None else 0
    ctx = f"waf-decision-v1|{ref}|epoch={epoch}".encode()
    payload = ctx + message_digest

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
        timestamp=timestamp if timestamp is not None else int(time.time()),
    )