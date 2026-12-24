# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Key Loading, Rotation, and HSM Integration.

Provides key management for PQC-extended WAF deployment:

- **Epoch-bound signing keys**: Derived via ``era_kdf.derive_era_key`` from
  a master seed + habitat + era. The WAF loads the current era's keys at
  startup and rotates automatically when the epoch advances.
- **ML-KEM-768 payment key**: Long-term key for payment reference
  encapsulation; rotated via new BubCert issuance from the CA.
- **HSM integration interface**: ``keys.py`` provides an interface for
  ``sign()`` and ``decapsulate()`` that can be backed by an HSM (future work,
  interface ready).

Key loading strategies:
1. **File-based**: Load from PEM/DER files on disk.
2. **Environment variables**: Load from base64-encoded env vars.
3. **HSM interface**: Pluggable backend for hardware security modules.
4. **Generated (sandbox)**: Generate ephemeral keys for testing.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Any, Optional, Protocol

from algovoi_waf.pqc_profile import (
    FirewallProfilePQC,
    PQCUnavailableError,
    _require_pqc_available,
)


class SigningKeyBackend(Protocol):
    """Protocol for signing key backends (file, env, HSM)."""

    def get_ed25519_key(self) -> Any:
        """Return the Ed25519 private key object."""
        ...

    def get_ml_dsa_key(self) -> Any:
        """Return the ML-DSA-65 private key object."""
        ...

    def get_mlkem_key(self) -> Any:
        """Return the ML-KEM-768 private key object."""
        ...


class FileKeyBackend:
    """Load keys from PEM/DER files on disk.

    Args:
        ed25519_path: Path to Ed25519 private key file (PEM or DER).
        ml_dsa_path: Path to ML-DSA-65 private key file (PEM or DER).
        mlkem_path: Path to ML-KEM-768 private key file (PEM or DER).
    """

    def __init__(
        self,
        *,
        ed25519_path: Optional[str] = None,
        ml_dsa_path: Optional[str] = None,
        mlkem_path: Optional[str] = None,
    ):
        self._ed25519_path = ed25519_path
        self._ml_dsa_path = ml_dsa_path
        self._mlkem_path = mlkem_path
        self._ed25519_key: Optional[Any] = None
        self._ml_dsa_key: Optional[Any] = None
        self._mlkem_key: Optional[Any] = None

    def _load_key(self, path: Optional[str], key_type: str) -> Any:
        """Load a key from a file path."""
        if path is None:
            return None

        if not os.path.exists(path):
            raise FileNotFoundError(f"{key_type} key file not found: {path}")

        from cryptography.hazmat.primitives import serialization

        with open(path, "rb") as f:
            pem_data = f.read()

        # Try PEM first, then DER
        try:
            return serialization.load_pem_private_key(pem_data, password=None)
        except Exception:
            try:
                return serialization.load_der_private_key(pem_data, password=None)
            except Exception as e:
                raise ValueError(f"Failed to load {key_type} key from {path}: {e}")

    def get_ed25519_key(self) -> Any:
        if self._ed25519_key is None:
            self._ed25519_key = self._load_key(self._ed25519_path, "Ed25519")
        return self._ed25519_key

    def get_ml_dsa_key(self) -> Any:
        if self._ml_dsa_key is None:
            self._ml_dsa_key = self._load_key(self._ml_dsa_path, "ML-DSA-65")
        return self._ml_dsa_key

    def get_mlkem_key(self) -> Any:
        if self._mlkem_key is None:
            self._mlkem_key = self._load_key(self._mlkem_path, "ML-KEM-768")
        return self._mlkem_key


class EnvKeyBackend:
    """Load keys from base64-encoded environment variables.

    Args:
        ed25519_var: Environment variable name for Ed25519 private key.
        ml_dsa_var: Environment variable name for ML-DSA-65 private key.
        mlkem_var: Environment variable name for ML-KEM-768 private key.
    """

    def __init__(
        self,
        *,
        ed25519_var: str = "WAF_ED25519_PRIVATE_KEY",
        ml_dsa_var: str = "WAF_ML_DSA_PRIVATE_KEY",
        mlkem_var: str = "WAF_ML_KEM_PRIVATE_KEY",
    ):
        self._ed25519_var = ed25519_var
        self._ml_dsa_var = ml_dsa_var
        self._mlkem_var = mlkem_var
        self._ed25519_key: Optional[Any] = None
        self._ml_dsa_key: Optional[Any] = None
        self._mlkem_key: Optional[Any] = None

    def _load_key_from_env(self, var_name: str, key_type: str) -> Any:
        """Load a key from a base64-encoded environment variable."""
        b64_data = os.environ.get(var_name)
        if b64_data is None:
            return None

        try:
            key_bytes = base64.b64decode(b64_data)
        except Exception as e:
            raise ValueError(f"Failed to decode {key_type} key from {var_name}: {e}")

        from cryptography.hazmat.primitives import serialization

        try:
            return serialization.load_der_private_key(key_bytes, password=None)
        except Exception:
            try:
                return serialization.load_pem_private_key(key_bytes, password=None)
            except Exception as e:
                raise ValueError(
                    f"Failed to load {key_type} key from {var_name}: {e}"
                )

    def get_ed25519_key(self) -> Any:
        if self._ed25519_key is None:
            self._ed25519_key = self._load_key_from_env(self._ed25519_var, "Ed25519")
        return self._ed25519_key

    def get_ml_dsa_key(self) -> Any:
        if self._ml_dsa_key is None:
            self._ml_dsa_key = self._load_key_from_env(self._ml_dsa_var, "ML-DSA-65")
        return self._ml_dsa_key

    def get_mlkem_key(self) -> Any:
        if self._mlkem_key is None:
            self._mlkem_key = self._load_key_from_env(self._mlkem_var, "ML-KEM-768")
        return self._mlkem_key


class GeneratedKeyBackend:
    """Generate ephemeral keys for testing/sandbox.

    Keys are generated once at construction and reused for the lifetime
    of the backend. Not suitable for production.
    """

    def __init__(self):
        self._ed25519_key: Optional[Any] = None
        self._ml_dsa_key: Optional[Any] = None
        self._mlkem_key: Optional[Any] = None

    def get_ed25519_key(self) -> Any:
        if self._ed25519_key is None:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
            self._ed25519_key = Ed25519PrivateKey.generate()
        return self._ed25519_key

    def get_ml_dsa_key(self) -> Any:
        if self._ml_dsa_key is None:
            _require_pqc_available()
            from cryptography.hazmat.primitives.asymmetric import mldsa
            self._ml_dsa_key = mldsa.MLDSA65PrivateKey.generate()
        return self._ml_dsa_key

    def get_mlkem_key(self) -> Any:
        if self._mlkem_key is None:
            _require_pqc_available()
            from cryptography.hazmat.primitives.asymmetric.mlkem import (
                MLKEM768PrivateKey,
            )
            generator = getattr(MLKEM768PrivateKey, "generate", None)
            if generator is not None:
                self._mlkem_key = generator()
            else:
                # Older cryptography without MLKEM768PrivateKey.generate():
                # derive from 64 fresh random seed bytes (d || z, FIPS 203).
                self._mlkem_key = MLKEM768PrivateKey.from_seed_bytes(os.urandom(64))
        return self._mlkem_key


def load_pqc_keys(
    *,
    backend: Optional[SigningKeyBackend] = None,
    ed25519_key: Optional[Any] = None,
    ml_dsa_key: Optional[Any] = None,
    mlkem_key: Optional[Any] = None,
) -> tuple[Any, Any, Any]:
    """Load PQC signing keys from a backend or direct arguments.

    Args:
        backend: A key backend (FileKeyBackend, EnvKeyBackend, etc.).
        ed25519_key: Direct Ed25519 private key object (overrides backend).
        ml_dsa_key: Direct ML-DSA-65 private key object (overrides backend).
        mlkem_key: Direct ML-KEM-768 private key object (overrides backend).

    Returns:
        Tuple of (ed25519_key, ml_dsa_key, mlkem_key).

    Raises:
        PQCUnavailableError: If ML-DSA-65 or ML-KEM-768 is unavailable (I10).
        ValueError: If no keys are provided and no backend is specified.
    """
    _require_pqc_available()

    if backend is not None:
        ed25519_key = ed25519_key or backend.get_ed25519_key()
        ml_dsa_key = ml_dsa_key or backend.get_ml_dsa_key()
        mlkem_key = mlkem_key or backend.get_mlkem_key()

    if ed25519_key is None or ml_dsa_key is None:
        raise ValueError(
            "No signing keys provided. Specify a backend or pass keys directly."
        )

    return ed25519_key, ml_dsa_key, mlkem_key


def create_pqc_profile_from_keys(
    *,
    habitat: bytes,
    epoch_source: Any,
    ed25519_key: Optional[Any] = None,
    ml_dsa_key: Optional[Any] = None,
    mlkem_key: Optional[Any] = None,
    backend: Optional[SigningKeyBackend] = None,
    ca: Optional[Any] = None,
    transparency_backend: Optional[Any] = None,
    require_transparency: bool = False,
    **profile_kwargs,
) -> FirewallProfilePQC:
    """Create a FirewallProfilePQC with keys loaded from a backend.

    This is a convenience function that combines key loading and profile
    creation. See ``load_pqc_keys`` for key loading details.

    Args:
        habitat: 32-byte chain habitat digest.
        epoch_source: Epoch source for time-bound enforcement.
        ed25519_key: Direct Ed25519 private key (overrides backend).
        ml_dsa_key: Direct ML-DSA-65 private key (overrides backend).
        mlkem_key: Direct ML-KEM-768 private key (overrides backend).
        backend: Key backend (FileKeyBackend, EnvKeyBackend, etc.).
        ca_trust_anchor_digest: Root cert digest for verification.
        transparency_backend: SCITT transparency backend.
        require_transparency: Whether transparency is required (F11).
        **profile_kwargs: Additional kwargs for FirewallProfilePQC.

    Returns:
        A configured FirewallProfilePQC instance.
    """
    ed25519, ml_dsa, mlkem = load_pqc_keys(
        backend=backend,
        ed25519_key=ed25519_key,
        ml_dsa_key=ml_dsa_key,
        mlkem_key=mlkem_key,
    )

    # Extract public keys for the profile
    ed25519_pk = ed25519.public_key()
    ml_dsa_pk = ml_dsa.public_key()
    mlkem_pk = mlkem.public_key() if mlkem is not None else None

    return FirewallProfilePQC(
        habitat=habitat,
        epoch_source=epoch_source,
        signing_key_ed25519=ed25519,
        signing_key_ml_dsa=ml_dsa,
        payment_ref_kem_pk=mlkem_pk.public_bytes_raw() if mlkem_pk else None,
        ca=ca,
        transparency_backend=transparency_backend,
        require_transparency=require_transparency,
        **profile_kwargs,
    )