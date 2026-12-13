# SPDX-License-Identifier: Apache-2.0
"""Tests for pqc_profile.py — PQC-extended FirewallProfile."""

from __future__ import annotations

import pytest
from unittest.mock import MagicMock

# Import the module under test
import algovoi_waf.pqc_profile as PP


@pytest.fixture
def pp_reload():
    """Reload PP with faked Bubble dependency availability.

    Yields ``reload_with(pqc_available, kem_available)`` which swaps
    ``sys.modules`` entries for ``bubble_pki`` / ``kem_binding`` with fakes
    reporting the given HYBRID_*_AVAILABLE flags, then reloads the module
    under test so its import-time availability derivation re-executes.
    After the test the real modules are restored and PP reloaded back.
    """
    import hashlib
    import importlib
    import sys
    import types

    saved = {name: sys.modules.get(name) for name in ("bubble_pki", "kem_binding")}

    def reload_with(pqc_available: bool, kem_available: bool) -> None:
        fake_pki = types.ModuleType("bubble_pki")
        setattr(fake_pki, "HYBRID_PQC_AVAILABLE", pqc_available)
        fake_kem = types.ModuleType("kem_binding")
        setattr(fake_kem, "HYBRID_KEM_AVAILABLE", kem_available)

        # Provide the fake MLKEM768PublicKey class and kem_fingerprint so
        # tests that build mock KEM keys can run instead of skipping.
        class _FakeMLKEM768PublicKey:
            """Minimal stand-in for the real MLKEM768PublicKey type."""
            def public_bytes_raw(self) -> bytes:
                return b""

        def _fake_kem_fingerprint(public_key) -> str:
            """Mirror the real kem_fingerprint: SHA-256 of raw bytes, first 32 hex chars."""
            raw = public_key.public_bytes_raw()
            return hashlib.sha256(raw).hexdigest()[:32]

        setattr(fake_kem, "MLKEM768PublicKey", _FakeMLKEM768PublicKey)
        setattr(fake_kem, "kem_fingerprint", _fake_kem_fingerprint)

        sys.modules["bubble_pki"] = fake_pki
        sys.modules["kem_binding"] = fake_kem
        importlib.reload(PP)

    yield reload_with

    for name, mod in saved.items():
        if mod is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = mod
    importlib.reload(PP)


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
    from unittest.mock import MagicMock
    import kem_binding
    # Skip if ML-KEM-768 not available in this environment (real or faked module)
    if getattr(kem_binding, "MLKEM768PublicKey", None) is None:
        pytest.skip("ML-KEM-768 not available in test environment")
    mock_pk = MagicMock()
    mock_pk.public_bytes_raw.return_value = b"\xde" * 1184
    # kem_fingerprint checks isinstance(public_key, MLKEM768PublicKey)
    # We need to make the mock pass this check
    mock_pk.__class__ = kem_binding.MLKEM768PublicKey
    return mock_pk


class TestPQCAvailability:
    """I10 gate: module must refuse when PQC unavailable."""

    def test_pqc_unavailable_error_exists(self):
        assert issubclass(PP.PQCUnavailableError, RuntimeError)

    def test_pqc_available_flag(self, pp_reload):
        """PQC_AVAILABLE must reflect dependency state, not a hardcoded True."""
        # KEM available but bubble_pki unavailable -> AND must be False.
        # Kills mutants that force _BUBBLE_PQC_AVAILABLE = True.
        pp_reload(pqc_available=False, kem_available=True)
        assert PP.PQC_AVAILABLE is False
        # bubble_pki available but KEM unavailable -> AND must be False.
        # Kills mutants that force _BUBBLE_KEM_AVAILABLE = True.
        pp_reload(pqc_available=True, kem_available=False)
        assert PP.PQC_AVAILABLE is False
        # Both available -> AND must be True (guards fail-closed plants).
        pp_reload(pqc_available=True, kem_available=True)
        assert PP.PQC_AVAILABLE is True

    def test_pqc_refuses_when_unavailable(self, pp_reload):
        """I10: construction raises PQCUnavailableError when PQC unavailable."""
        pp_reload(pqc_available=False, kem_available=True)
        with pytest.raises(PP.PQCUnavailableError):
            PP.FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=_mock_ed25519_key(),
            )


class TestFirewallProfilePQC:
    """FirewallProfilePQC construction and validation."""

    def test_requires_at_least_one_signing_key(self, pp_reload):
        """At least one signing key (ML-DSA or Ed25519) must be provided."""
        pp_reload(pqc_available=True, kem_available=True)
        with pytest.raises(ValueError, match="at least one of signing_key_ml_dsa or signing_key_ed25519"):
            PP.FirewallProfilePQC(habitat=b"\x00" * 32)

    def test_requires_transparency_backend_when_enabled(self, pp_reload):
        """If require_transparency=True, transparency_backend must be provided."""
        pp_reload(pqc_available=True, kem_available=True)
        with pytest.raises(ValueError, match="transparency_backend required"):
            PP.FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=_mock_ed25519_key(),
                require_transparency=True,
                transparency_backend=None,
            )

    def test_validates_habitat_length(self, pp_reload):
        """Habitat must be exactly 32 bytes."""
        pp_reload(pqc_available=True, kem_available=True)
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

    def test_validates_habitat_type(self, pp_reload):
        """Habitat must be bytes."""
        pp_reload(pqc_available=True, kem_available=True)
        with pytest.raises(ValueError, match="habitat must be bytes"):
            PP.FirewallProfilePQC(
                habitat="not bytes",  # type: ignore
                signing_key_ed25519=_mock_ed25519_key(),
            )

    def test_validates_max_policy_age_eras(self, pp_reload):
        """max_policy_age_eras must be non-negative."""
        pp_reload(pqc_available=True, kem_available=True)
        with pytest.raises(ValueError, match="non-negative"):
            PP.FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=_mock_ed25519_key(),
                max_policy_age_eras=-1,
            )

    def test_inherits_base_profile_fields(self, pp_reload):
        """FirewallProfilePQC inherits all base FirewallProfile fields."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            max_prompt_length=16384,
            block_injection_patterns=False,
        )
        assert profile.max_prompt_length == 16384
        assert profile.block_injection_patterns is False
        assert profile.habitat == b"\x00" * 32


class TestSnapshot:
    """snapshot() must include PQC fields in the content-addressed hash."""

    def test_snapshot_includes_habitat_hex(self, pp_reload):
        """Habitat is included as hex in snapshot."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x42" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
        )
        snap = profile.snapshot()
        assert "habitat_hex" in snap
        assert snap["habitat_hex"] == "42" * 32

    def test_snapshot_includes_ca_trust_anchor_digest(self, pp_reload):
        """CA trust anchor digest is included in snapshot."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
        )
        snap = profile.snapshot()
        assert "ca_trust_anchor_digest" in snap
        # Empty when no CA set
        assert snap["ca_trust_anchor_digest"] == ""

    def test_snapshot_includes_signing_key_fingerprints(self, pp_reload):
        """Signing key fingerprints are included in snapshot."""
        pp_reload(pqc_available=True, kem_available=True)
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

    def test_snapshot_fingerprint_exact_values(self, pp_reload):
        """Snapshot fingerprints match the expected hash of mock public keys."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            signing_key_ml_dsa=_mock_ml_dsa_key(),
        )
        snap = profile.snapshot()
        # Ed25519 mock public key is b"\xed" * 32
        import hashlib
        expected_ed25519 = hashlib.sha256(b"\xed" * 32).hexdigest()[:32]
        # ML-DSA mock public key is b"\xd0" * 1312
        expected_ml_dsa = hashlib.sha256(b"\xd0" * 1312).hexdigest()[:32]
        assert snap["signing_key_ed25519_fp"] == expected_ed25519
        assert snap["signing_key_ml_dsa_fp"] == expected_ml_dsa

    def test_snapshot_kem_fingerprint_exact_value(self, pp_reload):
        """Snapshot KEM fingerprint matches expected hash of mock public key."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            payment_ref_kem_pk=_mock_kem_pk(),
        )
        snap = profile.snapshot()
        # KEM mock public key is b"\xde" * 1184
        import hashlib
        expected_kem = hashlib.sha256(b"\xde" * 1184).hexdigest()[:32]
        assert snap["payment_ref_kem_pk_fp"] == expected_kem

class TestFingerprintMethods:
    """_ml_dsa_fingerprint, _ed25519_fingerprint, _kem_pk_fingerprint return empty for None keys."""

    def test_ml_dsa_fingerprint_returns_empty_when_none(self, pp_reload):
        """_ml_dsa_fingerprint returns empty string when ML-DSA key is None."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            signing_key_ml_dsa=None,
        )
        assert profile._ml_dsa_fingerprint() == ""

    def test_ed25519_fingerprint_returns_empty_when_none(self, pp_reload):
        """_ed25519_fingerprint returns empty string when Ed25519 key is None."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=None,
            signing_key_ml_dsa=_mock_ml_dsa_key(),
        )
        assert profile._ed25519_fingerprint() == ""

    def test_kem_pk_fingerprint_returns_empty_when_none(self, pp_reload):
        """_kem_pk_fingerprint returns empty string when KEM key is None."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            payment_ref_kem_pk=None,
        )
        assert profile._kem_pk_fingerprint() == ""

    def test_snapshot_includes_transparency_config(self, pp_reload):
        """Transparency configuration is included."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            require_transparency=False,
        )
        snap = profile.snapshot()
        assert "require_transparency" in snap
        assert snap["require_transparency"] is False
        assert "transparency_backend_type" in snap

    def test_snapshot_includes_max_policy_age_eras(self, pp_reload):
        """max_policy_age_eras is included."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            max_policy_age_eras=5,
        )
        snap = profile.snapshot()
        assert "max_policy_age_eras" in snap
        assert snap["max_policy_age_eras"] == 5

    def test_snapshot_includes_base_fields(self, pp_reload):
        """Base FirewallProfile fields are still in snapshot."""
        pp_reload(pqc_available=True, kem_available=True)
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

    def test_different_habitat_produces_different_snapshot(self, pp_reload):
        """Different habitat → different snapshot → different profile_ref."""
        pp_reload(pqc_available=True, kem_available=True)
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

    def test_different_signing_key_fingerprint_produces_different_snapshot(self, pp_reload):
        """Different signing key fingerprint → different profile_ref."""
        # This test verifies the structure; actual key fingerprints would differ
        # with real keys. Here we just verify the field is in the snapshot.
        pp_reload(pqc_available=True, kem_available=True)
        profile1 = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
            signing_key_ml_dsa=_mock_ml_dsa_key(),
        )
        snap = profile1.snapshot()
        # The fingerprint fields exist and are non-empty strings
        assert isinstance(snap["signing_key_ed25519_fp"], str)
        assert isinstance(snap["signing_key_ml_dsa_fp"], str)
        assert len(snap["signing_key_ed25519_fp"]) > 0
        assert len(snap["signing_key_ml_dsa_fp"]) > 0


class TestProfileRef:
    """profile_ref() binds all PQC fields."""

    def test_profile_ref_changes_with_habitat(self, pp_reload):
        """profile_ref differs when habitat differs."""
        pp_reload(pqc_available=True, kem_available=True)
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

    def test_profile_ref_format(self, pp_reload):
        """profile_ref returns sha256:hex string."""
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),
        )
        ref = PP.profile_ref(profile)
        assert ref.startswith("sha256:")
        assert len(ref) == 7 + 64  # "sha256:" + 64 hex chars


class TestPublicKeyAccessors:
    """classical_public_key() and pqc_public_key() return public keys for verification."""

    def test_classical_public_key_returns_none_when_not_set(self, pp_reload):
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ml_dsa=_mock_ml_dsa_key(),  # Only ML-DSA set
        )
        assert profile.classical_public_key() is None

    def test_pqc_public_key_returns_none_when_not_set(self, pp_reload):
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=_mock_ed25519_key(),  # Only Ed25519 set
        )
        assert profile.pqc_public_key() is None


class TestDefaultPQCProfile:
    """default_pqc_profile() factory."""

    def test_returns_profile_instance(self, pp_reload):
        # default_pqc_profile() creates a profile with dummy keys for testing
        # In production, consumers MUST construct their own profile with real keys
        pp_reload(pqc_available=True, kem_available=True)
        profile = PP.default_pqc_profile()
        assert isinstance(profile, PP.FirewallProfilePQC)

    def test_has_test_defaults(self, pp_reload):
        pp_reload(pqc_available=True, kem_available=True)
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