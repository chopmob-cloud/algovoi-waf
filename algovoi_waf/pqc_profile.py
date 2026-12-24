# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — PQC-Extended Firewall Profile.

Extends ``FirewallProfile`` with post-quantum cryptographic enforcement:
- Chain habitat binding (from ``algovoi_bubble.chain_context``)
- Hybrid ML-DSA-65 + Ed25519 signing keys for decision receipts
- ML-KEM-768 public key for payment reference encapsulation
- Bubble CA trust anchor for caller certificate verification
- Epoch source for time-bound enforcement
- SCITT transparency backend for public audit trail

The ``snapshot()`` method is overridden to include all PQC fields in the
content-addressed ``profile_ref()``, ensuring that different habitats, keys,
or trust anchors produce distinct profile hashes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, fields
from typing import Any, Optional

from algovoi_waf.gate import FirewallProfile, profile_ref as base_profile_ref

# Type aliases for external dependencies (avoid circular imports at module level)
# These are imported lazily in functions that need them
BubbleCA = Any
EpochSource = Any
ScittTransparencyBackend = Any
MLDSAPrivateKey = Any
Ed25519PrivateKey = Any
MLKEMPublicKey = Any

# I10 gate flag — set True when Bubble PQC primitives are available
try:
    import bubble_pki
    _BUBBLE_PQC_AVAILABLE = bubble_pki.HYBRID_PQC_AVAILABLE
except ImportError:
    _BUBBLE_PQC_AVAILABLE = False

try:
    import kem_binding
    _BUBBLE_KEM_AVAILABLE = kem_binding.HYBRID_KEM_AVAILABLE
except ImportError:
    _BUBBLE_KEM_AVAILABLE = False

PQC_AVAILABLE = _BUBBLE_PQC_AVAILABLE and _BUBBLE_KEM_AVAILABLE


class PQCUnavailableError(RuntimeError):
    """Raised when PQC primitives are not available in the toolchain (I10)."""
    pass


def _require_pqc_available() -> None:
    """I10 gate: refuse immediately if PQC primitives unavailable."""
    if not PQC_AVAILABLE:
        raise PQCUnavailableError(
            "PQC primitives unavailable: install algovoi-bubble with cryptography>=50 "
            "(requires ML-DSA-65, ML-KEM-768, Ed25519)"
        )


@dataclass(frozen=True)
class FirewallProfilePQC(FirewallProfile):
    """PQC-extended firewall profile.

    All PQC fields are included in ``snapshot()`` so that ``profile_ref()``
    binds the enforcement policy to the specific habitat, keys, and trust anchors.
    Two profiles with different habitats or different signing keys will have
    different ``profile_ref`` hashes.

    Args:
        habitat: 32-byte chain habitat digest (from algovoi_bubble.chain_context).
                 Enforces that all callers operate within this chain context.
        ca: BubbleCA instance for verifying caller certificate chains.
        epoch_source: EpochSource providing the current authentic epoch.
        signing_key_ml_dsa: ML-DSA-65 private key for hybrid signing (PQC half).
        signing_key_ed25519: Ed25519 private key for hybrid signing (classical half).
        payment_ref_kem_pk: ML-KEM-768 public key for payment reference encapsulation.
        require_transparency: If True, every decision must be recorded to SCITT.
        transparency_backend: ScittTransparencyBackend instance (sebbi.pro or self-hosted).
        max_policy_age_eras: Maximum era age for accepted certificates (default 10).
    """

    # PQC fields — all included in snapshot() for content-addressing
    habitat: bytes = b""
    ca: Optional[BubbleCA] = None
    epoch_source: Optional[EpochSource] = None
    signing_key_ml_dsa: Optional[MLDSAPrivateKey] = None
    signing_key_ed25519: Optional[Ed25519PrivateKey] = None
    payment_ref_kem_pk: Optional[MLKEMPublicKey] = None
    require_transparency: bool = False
    transparency_backend: Optional[ScittTransparencyBackend] = None
    max_policy_age_eras: int = 10

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_pqc_available()

        if self.habitat:
            if not isinstance(self.habitat, bytes):
                raise ValueError("habitat must be bytes")
            if len(self.habitat) != 32:
                raise ValueError(f"habitat must be 32 bytes (got {len(self.habitat)})")

        if self.max_policy_age_eras < 0:
            raise ValueError("max_policy_age_eras must be non-negative")

        # At least one signing key is required.  A single-key profile can be
        # constructed (e.g. for profile_ref/fingerprint use) but cannot sign
        # or verify a hybrid receipt: sign_decision() refuses unless BOTH
        # keys are present, and verify() answers False when either public key
        # is missing.
        if self.signing_key_ml_dsa is None and self.signing_key_ed25519 is None:
            raise ValueError("at least one of signing_key_ml_dsa or signing_key_ed25519 must be set")

        # If transparency required, backend must be provided
        if self.require_transparency and self.transparency_backend is None:
            raise ValueError("transparency_backend required when require_transparency=True")

    def snapshot(self) -> dict[str, Any]:
        """Deterministic, JSON-safe document — the preimage of ``profile_ref``.

        Extends the base profile snapshot with PQC fields. All binary fields
        are hex-encoded for JSON compatibility and stable hashing.
        """
        base = super().snapshot()

        # Import here to avoid circular imports at module level
        # Note: bubble packages are installed as top-level modules (bubble_pki, kem_binding)
        try:
            import kem_binding
        except ImportError:
            kem_binding = None
        try:
            import bubble_pki
        except ImportError:
            bubble_pki = None

        pqc_fields = {
            # Habitat (hex-encoded for JSON)
            "habitat_hex": self.habitat.hex() if self.habitat else "",

            # CA trust anchor digest (if set)
            "ca_trust_anchor_digest": self._ca_trust_anchor_digest(),

            # Signing key fingerprints (hex-encoded public key hashes)
            "signing_key_ml_dsa_fp": self._ml_dsa_fingerprint(),
            "signing_key_ed25519_fp": self._ed25519_fingerprint(),

            # Payment KEM public key fingerprint
            "payment_ref_kem_pk_fp": self._kem_pk_fingerprint(),

            # Transparency config
            "require_transparency": self.require_transparency,
            "transparency_backend_type": type(self.transparency_backend).__name__ if self.transparency_backend else "",

            # Policy age limit
            "max_policy_age_eras": self.max_policy_age_eras,
        }

        # Merge: base fields first, then PQC fields (PQC fields override any base collision)
        return {**base, **pqc_fields}

    @property
    def ca_trust_anchor(self):
        """The CA's self-signed root certificate, used as a trust anchor.
        
        Returns None if no CA is configured or the CA has not self-signed yet.
        """
        if self.ca is None:
            return None
        try:
            return self.ca.own_cert
        except Exception:
            return None

    def _ca_trust_anchor_digest(self) -> str:
        """Return hex digest of CA trust anchor, or empty string."""
        if self.ca is None:
            return ""
        try:
            anchor = self.ca_trust_anchor
            if anchor is None:
                return ""
            import hashlib
            return hashlib.sha256(anchor.cert_digest()).hexdigest()
        except Exception:
            pass
        return ""

    def _ml_dsa_fingerprint(self) -> str:
        """Return fingerprint of ML-DSA-65 public key, or empty string."""
        if self.signing_key_ml_dsa is None:
            return ""
        try:
            # ML-DSA private key has .public_key() method
            pub = self.signing_key_ml_dsa.public_key()
            if hasattr(pub, 'public_bytes_raw'):
                import hashlib
                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:32]
        except Exception:
            pass
        return ""

    def _ed25519_fingerprint(self) -> str:
        """Return fingerprint of Ed25519 public key, or empty string."""
        if self.signing_key_ed25519 is None:
            return ""
        try:
            pub = self.signing_key_ed25519.public_key()
            if hasattr(pub, 'public_bytes_raw'):
                import hashlib
                return hashlib.sha256(pub.public_bytes_raw()).hexdigest()[:32]
        except Exception:
            pass
        return ""

    def _kem_pk_fingerprint(self) -> str:
        """Return fingerprint of ML-KEM-768 public key, or empty string."""
        if self.payment_ref_kem_pk is None:
            return ""
        try:
            import kem_binding
            return kem_binding.kem_fingerprint(self.payment_ref_kem_pk)
        except Exception:
            return ""

    def classical_public_key(self) -> Optional[Any]:
        """Return Ed25519 public key for verification, or None."""
        if self.signing_key_ed25519 is None:
            return None
        return self.signing_key_ed25519.public_key()

    def pqc_public_key(self) -> Optional[Any]:
        """Return ML-DSA-65 public key for verification, or None."""
        if self.signing_key_ml_dsa is None:
            return None
        return self.signing_key_ml_dsa.public_key()


def profile_ref(profile: FirewallProfilePQC) -> str:
    """``sha256:`` + SHA-256(JCS(profile)) — pinnable address of the PQC policy in force.

    Uses the base ``profile_ref`` implementation which calls ``profile.snapshot()``.
    Since ``FirewallProfilePQC`` overrides ``snapshot()`` to include PQC fields,
    the resulting hash binds the habitat, keys, and trust anchors.
    """
    return base_profile_ref(profile)


# Default PQC profile factory — returns a profile with an ephemeral test key.
# For production, consumers must construct their own with real keys.
def default_pqc_profile() -> FirewallProfilePQC:
    """Factory for a PQC profile with an ephemeral Ed25519 test key.

    The Ed25519 half is a real freshly generated key (never a mock object).
    The profile deliberately carries no ML-DSA-65 key, so ``sign_decision``
    refuses (``PQCUnavailableError``: hybrid signing needs both halves) until
    a consumer supplies a full key pair.  In production, consumers MUST
    construct their own profile with real keys.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    return FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=Ed25519PrivateKey.generate(),
    )