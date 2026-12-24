# SPDX-License-Identifier: Apache-2.0
"""Tests for pqc_scope.py — PQC Object Scope Enforcement."""

from __future__ import annotations

import pytest
from unittest.mock import MagicMock

# Import the module under test
import algovoi_waf.pqc_scope as PS


def _mock_ed25519_key():
    mock_priv = MagicMock()
    mock_pub = MagicMock()
    mock_pub.public_bytes_raw.return_value = b"\xed" * 32
    mock_priv.public_key.return_value = mock_pub
    return mock_priv


def _mock_bubble_ca():
    """Create a mock BubbleCA with trust_anchors."""
    mock_ca = MagicMock()
    mock_ca.trust_anchors = []
    return mock_ca


def _mock_epoch_source():
    """Create a mock EpochSource."""
    mock_es = MagicMock()
    mock_es.current_epoch.return_value = 7
    return mock_es


def _mock_profile(habitat=b"\x00" * 32):
    """Create a mock FirewallProfilePQC."""
    mock_profile = MagicMock()
    mock_profile.habitat = habitat
    return mock_profile


def _mock_store():
    """Create a mock store for ObjectScope that allows by default."""
    mock_store = MagicMock()
    mock_store.check.return_value = True  # Base check allows by default
    mock_store.claim.return_value = True
    return mock_store


def _mock_bubcert():
    """Create a mock BubCert."""
    mock_cert = MagicMock()
    return mock_cert


def _mock_bubcert_chain():
    """Create a mock certificate chain (list of BubCert)."""
    return [_mock_bubcert()]


class TestPQCObjectScope:
    """PQCObjectScope construction and validation."""

    def test_requires_profile_ca_epoch_source(self):
        """All three dependencies are required."""
        profile = _mock_profile()
        ca = _mock_bubble_ca()
        epoch_source = _mock_epoch_source()
        store = _mock_store()

        scope = PS.PQCObjectScope(
            profile=profile,
            ca=ca,
            epoch_source=epoch_source,
            store=store,
        )
        assert scope.profile is profile
        assert scope.ca is ca
        assert scope.epoch_source is epoch_source

    def test_set_caller_cert(self):
        """set_caller_chain stores the certificate chain for next check."""
        scope = PS.PQCObjectScope(
            profile=_mock_profile(),
            ca=_mock_bubble_ca(),
            epoch_source=_mock_epoch_source(),
            store=_mock_store(),
        )
        chain = _mock_bubcert_chain()
        scope.set_caller_chain(chain)
        assert scope._current_caller_chain is chain

    def test_caller_chain_is_context_local_and_consumed(self):
        """A chain is invisible to another context and consumed by one check()."""
        import contextvars

        scope = PS.PQCObjectScope(
            profile=_mock_profile(),
            ca=_mock_bubble_ca(),
            epoch_source=_mock_epoch_source(),
            store=_mock_store(),
        )
        chain = _mock_bubcert_chain()
        scope.set_caller_chain(chain)
        assert contextvars.Context().run(lambda: scope._current_caller_chain) is None

        import algovoi_waf.pqc_scope as pqc_scope_mod
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: {
            "habitat": b"\x00" * 32, "subject_id": "caller123"}
        try:
            first = scope.check("caller123", "tasks/send", {"id": "obj1"})
            second = scope.check("caller123", "tasks/send", {"id": "obj2"})
        finally:
            pqc_scope_mod.verify_chain = original_verify
        assert first.allowed is True
        assert second.allowed is False
        assert second.reason == "certificate-required"


class TestCheck:
    """PQCObjectScope.check() behavior.

    These tests verify the PQC logic by setting up the base ObjectScope.check()
    to return allow (via store.check returning True), then verifying the PQC
    layer's additional checks.
    """

    def _make_scope(self, habitat=b"\x00" * 32, store=None):
        """Create a PQCObjectScope with a store that allows by default."""
        if store is None:
            store = _mock_store()
        return PS.PQCObjectScope(
            profile=_mock_profile(habitat=habitat),
            ca=_mock_bubble_ca(),
            epoch_source=_mock_epoch_source(),
            store=store,
        )

    def test_allows_when_base_allows_and_cert_valid(self):
        """Allow when base check passes, cert provided, chain valid, habitat matches."""
        scope = self._make_scope()
        cert = _mock_bubcert()
        scope.set_caller_chain(_mock_bubcert_chain())

        # Mock verify_chain to return valid result with matching habitat
        import algovoi_waf.pqc_scope as pqc_scope_mod
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: {
            "habitat": b"\x00" * 32,
            "subject_id": "caller123",
        }
        try:
            decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify

        assert decision.allowed is True
        assert decision.reason == "allow"

    def test_denies_when_base_denies(self):
        """Deny immediately if base ObjectScope denies."""
        store = _mock_store()
        store.check.return_value = False  # Base check denies
        scope = self._make_scope(store=store)

        decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        assert decision.allowed is False
        assert decision.reason == "foreign-or-absent"

    def test_denies_when_no_caller_cert(self):
        """Deny with 'certificate-required' when no cert provided."""
        scope = self._make_scope()
        # Don't set caller cert

        decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        assert decision.allowed is False
        assert decision.reason == "certificate-required"

    def test_denies_when_verify_chain_fails(self):
        """Deny with 'invalid-certificate-chain' when verify_chain raises."""
        scope = self._make_scope()
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        class BubCertError(Exception):
            pass
        original_verify = pqc_scope_mod.verify_chain
        original_error = pqc_scope_mod.BubCertError
        pqc_scope_mod.verify_chain = lambda **kw: (_ for _ in ()).throw(BubCertError("bad chain"))
        pqc_scope_mod.BubCertError = BubCertError
        try:
            decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify
            pqc_scope_mod.BubCertError = original_error

        assert decision.allowed is False
        assert decision.reason == "invalid-certificate-chain"

    def test_denies_when_habitat_mismatch(self):
        """Deny with 'foreign-or-absent' when cert habitat != profile habitat."""
        scope = self._make_scope()
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: {
            "habitat": b"\x01" * 32,  # Different habitat (e.g., Ethereum)
            "subject_id": "caller123",
        }
        try:
            decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify

        assert decision.allowed is False
        assert decision.reason == "foreign-or-absent"

    def test_denies_when_subject_mismatch(self):
        """Deny with 'identity-mismatch' when verified subject != caller."""
        scope = self._make_scope()
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: {
            "habitat": b"\x00" * 32,
            "subject_id": "different-caller",
        }
        try:
            decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify

        assert decision.allowed is False
        assert decision.reason == "identity-mismatch"

    def test_allows_when_habitat_and_subject_equal_but_distinct_objects(self):
        """Equal-value but distinct-object habitat/subject must still be allowed.

        Pins value equality (not object identity) as the contract, so an
        identity-comparison mutant (`is not`) is killed: bytes(32) and a
        runtime-joined string are guaranteed fresh objects equal in value.
        """
        scope = self._make_scope(habitat=bytes(32))
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: {
            "habitat": bytes(32),  # equal value, distinct object
            "subject_id": "".join(["caller", "123"]),  # equal value, distinct object
        }
        try:
            decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify

        assert decision.allowed is True
        assert decision.reason == "allow"

    def test_unexpected_exception_from_verify_chain_propagates(self):
        """Only BubCertError is a handled chain failure; other exception types
        must propagate (fail loudly), not be silently converted to a deny.

        Kills catch-broadening mutants (except Exception / bare except).
        """
        scope = self._make_scope()
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        if pqc_scope_mod.BubCertError is Exception:
            pytest.skip(
                "bubble_pki absent: BubCertError falls back to Exception, so "
                "the propagate-vs-catch premise does not hold in this environment"
            )
        original_verify = pqc_scope_mod.verify_chain
        pqc_scope_mod.verify_chain = lambda **kw: (_ for _ in ()).throw(ValueError("boom"))
        try:
            with pytest.raises(ValueError):
                scope.check("caller123", "tasks/send", {"id": "obj1"})
        finally:
            pqc_scope_mod.verify_chain = original_verify

    def test_denies_when_pqc_unavailable(self, monkeypatch):
        """verify_chain = None (bubble_pki absent) must deny 'pqc-unavailable'.

        Kills the mutant that skips the unavailable check: without it the
        code would call None and crash instead of failing closed.
        """
        scope = self._make_scope()
        scope.set_caller_chain(_mock_bubcert_chain())

        import algovoi_waf.pqc_scope as pqc_scope_mod
        monkeypatch.setattr(pqc_scope_mod, "verify_chain", None)
        decision = scope.check("caller123", "tasks/send", {"id": "obj1"})
        assert decision.allowed is False
        assert decision.reason == "pqc-unavailable"


class TestCreatePQCObjectScope:
    """Factory function."""

    def test_returns_initialized_scope(self):
        """create_pqc_object_scope returns properly initialized PQCObjectScope."""
        profile = _mock_profile()
        ca = _mock_bubble_ca()
        epoch_source = _mock_epoch_source()
        store = _mock_store()

        scope = PS.create_pqc_object_scope(profile, ca, epoch_source, store)

        assert isinstance(scope, PS.PQCObjectScope)
        assert scope.profile is profile
        assert scope.ca is ca
        assert scope.epoch_source is epoch_source


if __name__ == "__main__":
    pytest.main([__file__, "-v"])