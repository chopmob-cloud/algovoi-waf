# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Epoch-Bound Key Loading.

Derives Ed25519 + ML-DSA-65 signing keys and an ML-KEM-768 encapsulation key
from a master seed, a habitat digest, and an era index, using the same
HKDF-SHA-256 construction as :mod:`era_kdf` in the Bubble package.  Keys
are bound to their era: a key derived for era N cannot be used to sign in
era M, because the context string embeds the era.

The loader exposes three key pairs:
- ``classical_key``: Ed25519 private key (signature)
- ``pqc_key``: ML-DSA-65 private key (signature)
- ``kem_key``: ML-KEM-768 private key (encapsulation)

Each is derived deterministically from ``(master_seed, habitat, era)`` so
that any party holding the same triple can reproduce the same keys.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# Key derivation purposes (domain-separated, like era_kdf.py)
_PURPOSE_SIGN_ED25519 = b"algovoi-waf-sign-ed25519-v1"
_PURPOSE_SIGN_ML_DSA = b"algovoi-waf-sign-ml-dsa-65-v1"
_PURPOSE_KEM_MLKEM768 = b"algovoi-waf-kem-ml-kem-768-v1"


def _derive_key(master_seed: bytes, habitat: bytes, era: int, purpose: bytes, length: int) -> bytes:
    """HKDF-SHA-256 derivation: info = purpose || habitat || era_le64."""
    era_bytes = era.to_bytes(8, "little")
    info = purpose + b"|" + habitat + b"|" + era_bytes
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
    )
    return hkdf.derive(master_seed)


@dataclass(frozen=True)
class EraKeys:
    """A set of epoch-bound keys derived from ``(master_seed, habitat, era)``.

    All three keys are deterministic: the same triple always produces the
    same keys, so any party can reproduce them without a key distribution
    channel.
    """

    classical_key: Ed25519PrivateKey   # Ed25519 signing key
    pqc_key: MLDSA65PrivateKey         # ML-DSA-65 signing key
    kem_key: MLKEM768PrivateKey        # ML-KEM-768 encapsulation key

    @property
    def classical_public_key(self):
        """The Ed25519 public key (for verification)."""
        return self.classical_key.public_key()

    @property
    def pqc_public_key(self):
        """The ML-DSA-65 public key (for verification)."""
        return self.pqc_key.public_key()

    @property
    def kem_public_key(self):
        """The ML-KEM-768 public key (for encapsulation)."""
        return self.kem_key.public_key()


class KeyLoader:
    """Derives era-bound keys from a master seed, habitat, and era index.

    Usage::

        loader = KeyLoader.from_seed(master_seed, habitat)
        keys = loader.keys_for_era(era=5)
        # keys.classical_key, keys.pqc_key, keys.kem_key are ready to use
    """

    def __init__(self, master_seed: bytes, habitat: bytes) -> None:
        if len(master_seed) < 16:
            raise ValueError("master_seed must be at least 16 bytes")
        if len(habitat) != 32:
            raise ValueError("habitat must be exactly 32 bytes")
        self._master_seed = master_seed
        self._habitat = habitat

    @classmethod
    def from_seed(cls, master_seed: bytes, habitat: bytes) -> "KeyLoader":
        """Construct a KeyLoader from raw seed and habitat bytes."""
        return cls(master_seed, habitat)

    @classmethod
    def from_era_kdf(cls, master_seed: bytes, habitat: bytes, era: int) -> EraKeys:
        """Convenience: derive keys for a single era in one call."""
        loader = cls(master_seed, habitat)
        return loader.keys_for_era(era)

    def keys_for_era(self, era: int) -> EraKeys:
        """Derive the full key set for *era*.

        Args:
            era: Non-negative era index.  Era 0 is the genesis era.

        Returns:
            EraKeys with classical, PQC, and KEM keys all derived from
            ``(master_seed, habitat, era)``.
        """
        if era < 0:
            raise ValueError(f"era must be non-negative, got {era}")

        # Ed25519: 32-byte seed
        ed_seed = _derive_key(
            self._master_seed, self._habitat, era,
            _PURPOSE_SIGN_ED25519, 32,
        )
        classical_key = Ed25519PrivateKey.from_private_bytes(ed_seed)

        # ML-DSA-65: 32-byte seed (FIPS 204 allows 32-byte seeds)
        mldsa_seed = _derive_key(
            self._master_seed, self._habitat, era,
            _PURPOSE_SIGN_ML_DSA, 32,
        )
        pqc_key = MLDSA65PrivateKey.from_seed_bytes(mldsa_seed)

        # ML-KEM-768: 64-byte seed (FIPS 203 requires 64 bytes)
        # Derive two 32-byte halves and concatenate
        kem_half1 = _derive_key(
            self._master_seed, self._habitat, era,
            _PURPOSE_KEM_MLKEM768 + b"|half1", 32,
        )
        kem_half2 = _derive_key(
            self._master_seed, self._habitat, era,
            _PURPOSE_KEM_MLKEM768 + b"|half2", 32,
        )
        kem_seed = kem_half1 + kem_half2  # 64 bytes
        kem_key = MLKEM768PrivateKey.from_seed_bytes(kem_seed)

        return EraKeys(
            classical_key=classical_key,
            pqc_key=pqc_key,
            kem_key=kem_key,
        )
