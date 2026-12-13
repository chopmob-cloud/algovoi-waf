# SPDX-License-Identifier: Apache-2.0
"""Tests for pqc_scope.py — PQC Object Scope Enforcement.

Top-level test functions only, matching the estate's suite convention so the
packaging derivation (tests/test_packaging.py::_count_tests) can count them.

The Bubble verify_chain primitive is monkeypatched per test so the scope logic
(habitat binding, subject binding, fail-closed paths) is exercised without a
live CA.  Equality is tested with content-equal but never-identical values
(_EqualBytes/_EqualStr) so an `is not` swap in the source is caught.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

import algovoi_waf.pqc_scope as PS
from bubble_pki import BubCertError

HABITAT = b"\x00" * 32
OTHER_HABITAT = b"\x01" * 32
CALLER = "agent-test"


class _EqualBytes(bytes):
    """Content-equal to HABITAT but a distinct object: kills `is not` mutants."""


class _EqualStr(str):
    """Content-equal to CALLER but a distinct object: kills `is not` mutants."""


class _Profile:
    """Minimal PQC firewall profile: habitat + a classified allowlist."""

    def __init__(self, habitat=HABITAT):
        self.habitat = habitat
        self.allowed_methods = ["tasks/get"]
        self.object_scope_unknown_ids = "deny"


class _Store:
    """Task store double: reports ownership (or not) for every object."""

    def __init__(self, owned=True):
        self._owned = owned

    def check(self, object_id, caller):
        return self._owned


def _scope(store=None, habitat=HABITAT):
    ca = MagicMock()
    ca.trust_anchors = ()
    return PS.PQCObjectScope(
        profile=_Profile(habitat),
        ca=ca,
        epoch_source=MagicMock(),
        store=store if store is not None else _Store(),
    )


def _valid_verified(**overrides):
    """A verified-chain mapping that passes habitat + subject binding."""
    verified = {"habitat": HABITAT, "subject_id": CALLER}
    verified.update(overrides)
    return verified


def _allowing_chain(monkeypatch, **overrides):
    """Patch verify_chain to accept any chain and return *overrides*."""
    monkeypatch.setattr(PS, "verify_chain", lambda **kw: _valid_verified(**overrides))


# --- base decision is honoured ----------------------------------------------

def test_denies_when_base_denies():
    """A base refusal (foreign object) is returned as-is, before any cert check."""
    scope = _scope(store=_Store(owned=False))
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    # The reason must name the base case, not the cert case: skipping or
    # inverting the base check would surface "certificate-required" instead.
    assert decision.reason == "foreign-or-absent"


def test_base_deny_still_consumes_one_shot_chain(monkeypatch):
    """A base refusal must still consume the one-shot chain: a later call
    without a fresh set_caller_chain() is refused, not served from the stale
    chain. Pins the docstring contract (one check() call consumes the chain)."""
    _allowing_chain(monkeypatch)  # verify_chain would accept any presented chain
    store = _Store(owned=False)  # base denies
    scope = _scope(store=store)
    scope.set_caller_chain([MagicMock()])
    # Call 1: base denies (foreign object); the chain must still be consumed.
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "foreign-or-absent"
    # Base now allows, but no fresh chain was set since call 1.
    store._owned = True
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "certificate-required"


def test_denies_when_no_caller_cert(monkeypatch):
    """With the base allowing but no caller chain set, the call is refused."""
    _allowing_chain(monkeypatch)  # if the cert gate is skipped, this would allow
    scope = _scope()
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "certificate-required"


# --- habitat binding ----------------------------------------------------------

def test_denies_when_habitat_mismatch(monkeypatch):
    """A chain verified under a foreign habitat is refused; an equal-but-
    distinct habitat object is accepted (equality, not identity)."""
    scope = _scope()
    scope.set_caller_chain([MagicMock()])
    _allowing_chain(monkeypatch, habitat=OTHER_HABITAT)
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "habitat-mismatch"

    # Equal content, distinct object: must still be accepted.
    scope.set_caller_chain([MagicMock()])
    _allowing_chain(monkeypatch, habitat=_EqualBytes(HABITAT))
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert decision.allowed


# --- subject binding ----------------------------------------------------------

def test_denies_when_subject_mismatch(monkeypatch):
    """A chain whose subject is not the caller is refused; an equal-but-
    distinct subject string is accepted (equality, not identity)."""
    scope = _scope()
    scope.set_caller_chain([MagicMock()])
    _allowing_chain(monkeypatch, subject_id="other-agent")
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "identity-mismatch"

    # Equal content, distinct object: must still be accepted.
    scope.set_caller_chain([MagicMock()])
    _allowing_chain(monkeypatch, subject_id=_EqualStr(CALLER))
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert decision.allowed


# --- verify_chain failure handling -------------------------------------------

def test_denies_when_verify_chain_fails(monkeypatch):
    """BubCertError becomes a refusal; any other exception propagates
    (the layer above fails closed, the scope layer does not swallow it)."""
    scope = _scope()
    scope.set_caller_chain([MagicMock()])

    def _raise_bubcert(**kw):
        raise BubCertError("bad chain")

    monkeypatch.setattr(PS, "verify_chain", _raise_bubcert)
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "invalid-certificate-chain"

    def _raise_valueerror(**kw):
        raise ValueError("not a certificate error")

    monkeypatch.setattr(PS, "verify_chain", _raise_valueerror)
    scope.set_caller_chain([MagicMock()])
    with pytest.raises(ValueError):
        scope.check(CALLER, "tasks/get", {"id": "task-1"})


# --- PQC unavailable ----------------------------------------------------------

def test_denies_when_pqc_unavailable(monkeypatch):
    """With the Bubble primitive absent, the scope refuses cleanly rather
    than crashing on a None call."""
    monkeypatch.setattr(PS, "verify_chain", None)
    scope = _scope()
    scope.set_caller_chain([MagicMock()])
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "pqc-unavailable"


# --- happy path ---------------------------------------------------------------

def test_allows_when_base_allows_and_cert_valid(monkeypatch):
    """Base ownership + a valid, habitat-bound, subject-bound chain allows.
    The chain is one-shot: the next check() without a fresh chain is refused."""
    _allowing_chain(monkeypatch)
    scope = _scope()
    scope.set_caller_chain([MagicMock()])
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert decision.allowed
    assert decision.object_id == "task-1"
    assert decision.reason == "allow"

    # One-shot consumption: without a fresh set_caller_chain(), the next
    # call must be refused rather than reusing the consumed chain.
    decision = scope.check(CALLER, "tasks/get", {"id": "task-1"})
    assert not decision.allowed
    assert decision.reason == "certificate-required"


# --- chain plumbing and factory ----------------------------------------------

def test_set_caller_cert():
    """set_caller_chain stores the chain for the next check()."""
    scope = _scope()
    chain = [MagicMock(), MagicMock()]
    scope.set_caller_chain(chain)
    assert scope._current_caller_chain == chain


def test_returns_initialized_scope():
    """The factory returns a fully initialised PQCObjectScope."""
    profile = _Profile()
    ca = MagicMock()
    epoch_source = MagicMock()
    store = _Store()
    scope = PS.create_pqc_object_scope(
        profile=profile, ca=ca, epoch_source=epoch_source, store=store,
    )
    assert isinstance(scope, PS.PQCObjectScope)
    assert scope.profile is profile
    assert scope.ca is ca
    assert scope.epoch_source is epoch_source
    assert scope._store is store


if __name__ == "__main__":
    pytest.main([__file__, "-v"])