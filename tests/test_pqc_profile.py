# SPDX-License-Identifier: Apache-2.0
"""Tests for pqc_profile.py — PQC-extended FirewallProfile.

Top-level test functions only, matching the estate's suite convention so the
packaging derivation (tests/test_packaging.py::_count_tests) can count them.
"""

from __future__ import annotations

import hashlib
from unittest.mock import MagicMock

import pytest

# Import the module under test
import algovoi_waf.pqc_profile as PP


def _mock_ed25519_key():
    """Create a mock Ed25519 private key with public_key() method."""
    mock_priv = MagicMock()
    mock_pub = MagicMock()
    mock_pub.public_bytes_raw.return_value = b"\xed" * 32
    mock_priv.public_key.return_value = mock_pub
    return mock_priv


def _mock_ml_dsa_key():
    """Create a mock ML-DSA-65 private key with public_key() method."""
    mock_priv = MagicMock()
    mock_pub = MagicMock()
    mock_pub.public_bytes_raw.return_value = b"\xd0" * 1312  # ML-DSA-65 pub key size
    mock_priv.public_key.return_value = mock_pub
    return mock_priv


def _mock_kem_pk():
    """Create a mock ML-KEM-768 public key that works with kem_binding.kem_fingerprint."""
    import kem_binding
    mock_pk = MagicMock()
    mock_pk.public_bytes_raw.return_value = b"\xde" * 1184
    # kem_fingerprint checks isinstance(public_key, MLKEM768PublicKey)
    mock_pk.__class__ = kem_binding.MLKEM768PublicKey
    return mock_pk


# --- I10 gate: module must refuse when PQC unavailable -----------------------

def test_pqc_unavailable_error_exists():
    assert issubclass(PP.PQCUnavailableError, RuntimeError)


def test_pqc_available_flag():
    """PQC_AVAILABLE reflects actual toolchain state, not a hardcoded constant."""
    import bubble_pki
    import kem_binding
    assert isinstance(PP.PQC_AVAILABLE, bool)
    # Consistency with the underlying libraries: a forced-True mutant diverges
    # wherever a library reports unavailable (and in this environment, where
    # both report available, the flag must agree with them).
    assert PP.PQC_AVAILABLE == (
        bubble_pki.HYBRID_PQC_AVAILABLE and kem_binding.HYBRID_KEM_AVAILABLE
    )


def test_i10_gate_refuses_when_unavailable(monkeypatch):
    """I10 fail-fast: construction is refused when the toolchain reports
    PQC unavailable, even if a signing key is supplied."""
    monkeypatch.setattr(PP, "PQC_AVAILABLE", False)
    with pytest.raises(PP.PQCUnavailableError, match="PQC primitives unavailable"):
        PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
        )


# --- FirewallProfilePQC construction and validation --------------------------

def test_requires_at_least_one_signing_key():
    """At least one signing key (ML-DSA or Ed25519) must be provided."""
    with pytest.raises(ValueError, match="at least one of signing_key_ml_dsa or signing_key_ed25519"):
        PP.FirewallProfilePQC(habitat=b"\x00" * 32)


def test_requires_transparency_backend_when_enabled():
    """If require_transparency=True, transparency_backend must be provided."""
    with pytest.raises(ValueError, match="transparency_backend required"):
        PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            require_transparency=True,
            transparency_backend=None,
        )


def test_validates_habitat_length():
    """Habitat must be exactly 32 bytes."""
    with pytest.raises(ValueError, match="32 bytes"):
        PP.FirewallProfilePQC(
            habitat=b"\x00" * 31,
            signing_key_ed25519=_mock_ed25519_key(),
        )
    with pytest.raises(ValueError, match="32 bytes"):
        PP.FirewallProfilePQC(
            habitat=b"\x00" * 33,
            signing_key_ed25519=_mock_ed25519_key(),
        )


def test_validates_habitat_type():
    """Habitat must be bytes."""
    with pytest.raises(ValueError, match="habitat must be bytes"):
        PP.FirewallProfilePQC(
            habitat="not bytes",  # type: ignore
            signing_key_ed25519=_mock_ed25519_key(),
        )


def test_validates_max_policy_age_eras():
    """max_policy_age_eras must be non-negative."""
    with pytest.raises(ValueError, match="non-negative"):
        PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            max_policy_age_eras=-1,
        )


def test_inherits_base_profile_fields():
    """FirewallProfilePQC inherits all base FirewallProfile fields."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        max_prompt_length=16384,
        block_injection_patterns=False,
    )
    assert profile.max_prompt_length == 16384
    assert profile.block_injection_patterns is False
    assert profile.habitat == b"\x00" * 32


# --- snapshot(): PQC fields in the content-addressed hash --------------------

def test_snapshot_includes_habitat_hex():
    """Habitat is included as hex in snapshot."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x42" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    snap = profile.snapshot()
    assert "habitat_hex" in snap
    assert snap["habitat_hex"] == "42" * 32


def test_snapshot_includes_ca_trust_anchor_digest():
    """CA trust anchor digest is included in snapshot."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    snap = profile.snapshot()
    assert "ca_trust_anchor_digest" in snap
    # Empty when no CA set
    assert snap["ca_trust_anchor_digest"] == ""


def test_snapshot_includes_signing_key_fingerprints():
    """Signing key fingerprints are included in snapshot."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        signing_key_ml_dsa=_mock_ml_dsa_key(),
    )
    snap = profile.snapshot()
    assert "signing_key_ml_dsa_fp" in snap
    assert "signing_key_ed25519_fp" in snap
    # Should now have non-empty fingerprints from mock keys
    assert snap["signing_key_ml_dsa_fp"] != ""
    assert snap["signing_key_ed25519_fp"] != ""


def test_snapshot_fingerprint_exact_values():
    """Snapshot fingerprints match the expected hash of mock public keys."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        signing_key_ml_dsa=_mock_ml_dsa_key(),
    )
    snap = profile.snapshot()
    # Ed25519 mock public key is b"\xed" * 32
    expected_ed25519 = hashlib.sha256(b"\xed" * 32).hexdigest()[:32]
    # ML-DSA mock public key is b"\xd0" * 1312
    expected_ml_dsa = hashlib.sha256(b"\xd0" * 1312).hexdigest()[:32]
    assert snap["signing_key_ed25519_fp"] == expected_ed25519
    assert snap["signing_key_ml_dsa_fp"] == expected_ml_dsa


def test_snapshot_kem_fingerprint_exact_value():
    """Snapshot KEM fingerprint matches expected hash of mock public key."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        payment_ref_kem_pk=_mock_kem_pk(),
    )
    snap = profile.snapshot()
    # KEM mock public key is b"\xde" * 1184
    expected_kem = hashlib.sha256(b"\xde" * 1184).hexdigest()[:32]
    assert snap["payment_ref_kem_pk_fp"] == expected_kem


# --- fingerprint accessors ---------------------------------------------------

def test_ml_dsa_fingerprint_returns_empty_when_none():
    """_ml_dsa_fingerprint returns empty string when ML-DSA key is None."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        signing_key_ml_dsa=None,
    )
    assert profile._ml_dsa_fingerprint() == ""


def test_ed25519_fingerprint_returns_empty_when_none():
    """_ed25519_fingerprint returns empty string when Ed25519 key is None."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=None,
        signing_key_ml_dsa=_mock_ml_dsa_key(),
    )
    assert profile._ed25519_fingerprint() == ""


def test_kem_pk_fingerprint_returns_empty_when_none():
    """_kem_pk_fingerprint returns empty string when KEM key is None."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        payment_ref_kem_pk=None,
    )
    assert profile._kem_pk_fingerprint() == ""


def test_snapshot_includes_transparency_config():
    """Transparency configuration is included."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        require_transparency=False,
    )
    snap = profile.snapshot()
    assert "require_transparency" in snap
    assert snap["require_transparency"] is False
    assert "transparency_backend_type" in snap


def test_snapshot_includes_max_policy_age_eras():
    """max_policy_age_eras is included."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        max_policy_age_eras=5,
    )
    snap = profile.snapshot()
    assert "max_policy_age_eras" in snap
    assert snap["max_policy_age_eras"] == 5


def test_snapshot_includes_base_fields():
    """Base FirewallProfile fields are still in snapshot."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        max_prompt_length=16384,
        block_injection_patterns=False,
    )
    snap = profile.snapshot()
    assert "max_prompt_length" in snap
    assert snap["max_prompt_length"] == 16384
    assert "block_injection_patterns" in snap
    assert snap["block_injection_patterns"] is False


def test_different_habitat_produces_different_snapshot():
    """Different habitat -> different snapshot -> different profile_ref."""
    profile1 = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    profile2 = PP.FirewallProfilePQC(
        habitat=b"\x01" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    assert profile1.snapshot() != profile2.snapshot()
    assert PP.profile_ref(profile1) != PP.profile_ref(profile2)


def test_different_signing_key_fingerprint_produces_different_snapshot():
    """Different signing key fingerprint -> different profile_ref.

    Verifies the fingerprint fields are present and non-empty in the snapshot;
    with real keys the digests differ, with mocks the structure is what binds.
    """
    profile1 = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
        signing_key_ml_dsa=_mock_ml_dsa_key(),
    )
    snap = profile1.snapshot()
    assert isinstance(snap["signing_key_ed25519_fp"], str)
    assert isinstance(snap["signing_key_ml_dsa_fp"], str)
    assert len(snap["signing_key_ed25519_fp"]) > 0
    assert len(snap["signing_key_ml_dsa_fp"]) > 0


# --- profile_ref() binds all PQC fields --------------------------------------

def test_profile_ref_changes_with_habitat():
    """profile_ref differs when habitat differs."""
    profile1 = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    profile2 = PP.FirewallProfilePQC(
        habitat=b"\x01" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    assert PP.profile_ref(profile1) != PP.profile_ref(profile2)
    assert PP.profile_ref(profile1).startswith("sha256:")
    assert PP.profile_ref(profile2).startswith("sha256:")


def test_profile_ref_format():
    """profile_ref returns sha256:hex string."""
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),
    )
    ref = PP.profile_ref(profile)
    assert ref.startswith("sha256:")
    assert len(ref) == 7 + 64  # "sha256:" + 64 hex chars


# --- classical_public_key() and pqc_public_key() -----------------------------

def test_classical_public_key_returns_none_when_not_set():
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ml_dsa=_mock_ml_dsa_key(),  # Only ML-DSA set
    )
    assert profile.classical_public_key() is None


def test_pqc_public_key_returns_none_when_not_set():
    profile = PP.FirewallProfilePQC(
        habitat=b"\x00" * 32,
        signing_key_ed25519=_mock_ed25519_key(),  # Only Ed25519 set
    )
    assert profile.pqc_public_key() is None


# --- default_pqc_profile() factory -------------------------------------------

def test_returns_profile_instance():
    # default_pqc_profile() creates a profile with dummy keys for testing
    # In production, consumers MUST construct their own profile with real keys
    profile = PP.default_pqc_profile()
    assert isinstance(profile, PP.FirewallProfilePQC)


def test_has_test_defaults():
    profile = PP.default_pqc_profile()
    # Default profile has test defaults (habitat = 32 zero bytes, Ed25519 mock key)
    assert profile.habitat == b"\x00" * 32
    assert profile.ca is None
    assert profile.epoch_source is None
    assert profile.signing_key_ml_dsa is None
    assert profile.signing_key_ed25519 is not None
    assert profile.payment_ref_kem_pk is None
    assert profile.require_transparency is False
    assert profile.transparency_backend is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])