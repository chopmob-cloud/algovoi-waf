# SPDX-License-Identifier: Apache-2.0
"""Tests for the five new PQC WAF modules.

Covers: pqc_decision, pqc_payment, pqc_behaviour, pqc_proxy, keys.
Each test exercises the security property it guards, not just the happy path.

Top-level test functions only, matching the estate's suite convention so the
packaging derivation (tests/test_packaging.py::_count_tests) can count them.
"""

import asyncio
import dataclasses
import os
import sys
from unittest import mock

import pytest

# Ensure bubble/src and waf/ are importable
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "..", "bubble", "src"))
sys.path.insert(0, os.path.join(_HERE, ".."))

from algovoi_waf.keys import KeyLoader
from algovoi_waf.pqc_decision import GateDecisionReceipt, issue_receipt
from algovoi_waf.pqc_payment import (
    check_payment_pqc,
    decapsulate_payment_ref,
    EncapsulatedPaymentRef,
)
from algovoi_waf.pqc_behaviour import PQCActorRiskTracker
from algovoi_waf.pqc_proxy import TransparentFirewallProxy
from algovoi_waf.pqc_profile import FirewallProfilePQC
from algovoi_waf.proxy import FirewallProxy


def _make_keys(era=5):
    """Derive a fresh key set for testing."""
    seed = os.urandom(32)
    habitat = bytes(range(32))
    loader = KeyLoader.from_seed(seed, habitat)
    return loader.keys_for_era(era), habitat


def _make_profile(keys, habitat):
    """Build a FirewallProfilePQC with the given keys."""
    return FirewallProfilePQC(
        habitat=habitat,
        signing_key_ed25519=keys.classical_key,
        signing_key_ml_dsa=keys.pqc_key,
    )


def _tracker(keys, habitat):
    """A risk tracker pinned to epoch 5."""
    return PQCActorRiskTracker(_make_profile(keys, habitat), epoch_source=lambda: 5)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _FakeCert:
    """A test certificate: data fields plus a callable verify().

    Mirrors the real credential contract — verify() is what authenticates;
    the epoch/habitat fields are only read after verify() succeeds.
    """

    def __init__(self, cert_epoch, habitat_digest, cert_epoch_end=None, valid=True):
        self.cert_epoch = cert_epoch
        self.habitat_digest = habitat_digest
        self.cert_epoch_end = cert_epoch_end if cert_epoch_end is not None else cert_epoch
        self._valid = valid

    def verify(self):
        return self._valid


# ── keys.py ─────────────────────────────────────────────────────────────


def test_deterministic_derivation():
    """Same (seed, habitat, era) always produces the same keys."""
    seed = b"fixed-seed-for-test" + b"\x00" * 15
    habitat = bytes(range(32))
    loader = KeyLoader.from_seed(seed, habitat)
    k1 = loader.keys_for_era(5)
    k2 = loader.keys_for_era(5)
    assert k1.classical_key.private_bytes_raw() == k2.classical_key.private_bytes_raw()
    assert k1.pqc_key.private_bytes_raw() == k2.pqc_key.private_bytes_raw()
    assert k1.kem_key.private_bytes_raw() == k2.kem_key.private_bytes_raw()


def test_era_bound():
    """Different eras produce different keys."""
    seed = b"fixed-seed-for-test" + b"\x00" * 15
    habitat = bytes(range(32))
    loader = KeyLoader.from_seed(seed, habitat)
    k5 = loader.keys_for_era(5)
    k6 = loader.keys_for_era(6)
    assert k5.classical_key.private_bytes_raw() != k6.classical_key.private_bytes_raw()


def test_habitat_bound():
    """Different habitats produce different keys."""
    seed = b"fixed-seed-for-test" + b"\x00" * 15
    loader = KeyLoader.from_seed(seed, bytes(range(32)))
    loader2 = KeyLoader.from_seed(seed, bytes(range(1, 33)))
    k1 = loader.keys_for_era(5)
    k2 = loader2.keys_for_era(5)
    assert k1.classical_key.private_bytes_raw() != k2.classical_key.private_bytes_raw()


def test_rejects_short_seed():
    """Master seed must be at least 16 bytes."""
    with pytest.raises(ValueError):
        KeyLoader.from_seed(b"short", bytes(range(32)))


def test_rejects_wrong_habitat_length():
    """Habitat must be exactly 32 bytes."""
    with pytest.raises(ValueError):
        KeyLoader.from_seed(b"x" * 32, b"short")


def test_rejects_negative_era():
    """Era must be non-negative."""
    loader = KeyLoader.from_seed(b"x" * 32, bytes(range(32)))
    with pytest.raises(ValueError):
        loader.keys_for_era(-1)


def test_from_era_kdf_convenience():
    """from_era_kdf produces the same keys as keys_for_era."""
    seed = b"fixed-seed-for-test" + b"\x00" * 15
    habitat = bytes(range(32))
    keys = KeyLoader.from_era_kdf(seed, habitat, 7)
    loader = KeyLoader.from_seed(seed, habitat)
    keys2 = loader.keys_for_era(7)
    assert keys.classical_key.private_bytes_raw() == keys2.classical_key.private_bytes_raw()


# ── pqc_decision.py ─────────────────────────────────────────────────────


def _issue(keys, habitat, profile, **overrides):
    defaults = dict(
        decision=True, reject_code=None, profile=profile,
        caller="agent-x", method="tasks/send",
        message={"method": "tasks/send", "params": {"task": {"id": "t1"}}},
        epoch=5, habitat=habitat,
        classical_key=keys.classical_key,
        pqc_key=keys.pqc_key,
    )
    defaults.update(overrides)
    return issue_receipt(**defaults)


def test_verify_with_correct_keys():
    """A correctly issued receipt verifies with the matching public keys."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    assert receipt.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_tampered_caller_fails():
    """Changing the caller invalidates both signatures."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    tampered = dataclasses.replace(receipt, caller="agent-y")
    assert not tampered.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_wrong_epoch_fails():
    """A receipt signed for era 5 does not verify in era 6."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile, epoch=5)
    tampered = dataclasses.replace(receipt, epoch=6)
    assert not tampered.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_wrong_habitat_fails():
    """A receipt bound to one habitat does not verify in another."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    tampered = dataclasses.replace(receipt, habitat=bytes(32))
    assert not tampered.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_missing_classical_sig_fails():
    """If the classical half is absent, verification fails (AND guard)."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    tampered = dataclasses.replace(receipt, classical_sig=None)
    assert not tampered.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_missing_pqc_sig_fails():
    """If the PQC half is absent, verification fails (AND guard)."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    tampered = dataclasses.replace(receipt, pqc_sig=None)
    assert not tampered.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_encode_decode_roundtrip():
    """encode() then decode() preserves verifiability."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile)
    raw = receipt.encode()
    decoded = GateDecisionReceipt.decode(raw)
    assert decoded.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_deny_receipt_verifies():
    """A denial receipt (decision=False) also verifies correctly."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    receipt = _issue(keys, habitat, profile, decision=False, reject_code="REJECT_SCHEMA")
    assert receipt.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )
    assert not receipt.decision
    assert receipt.reject_code == "REJECT_SCHEMA"


def test_same_key_rejected():
    """If the same key object is used for both roles, verification fails."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    # Use the same key for both classical and PQC roles
    receipt = _issue(
        keys, habitat, profile,
        pqc_key=keys.classical_key,  # Same key for both!
    )
    # Verification should fail because same_key=True
    assert not receipt.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.classical_public_key,
    )


# ── pqc_payment.py ──────────────────────────────────────────────────────


def test_no_ref_returns_ok_without_encapsulation():
    """When no payment ref is present, check passes without encapsulation."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    msg = {"method": "tasks/send", "params": {"task": {"id": "t1"}}}
    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=keys.kem_public_key,
        encrypt_payment_refs=True,
    )
    assert result.ok
    assert result.encapsulated is None


def test_encapsulation_roundtrip():
    """A payment ref is encapsulated and can be decapsulated."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    ref = {
        "scheme": "exact",
        "network": "algorand",
        "maxAmountRequired": "1000000",
        "payTo": "AGENT-XXXX",
        "asset": "Voi",
        "amount": "1000000",
    }
    msg = {"method": "tasks/send", "x402PaymentRef": ref}
    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=keys.kem_public_key,
        encrypt_payment_refs=True,
    )
    assert result.ok
    assert result.encapsulated is not None
    enc = result.encapsulated
    assert len(enc.kem_ciphertext) == 1088
    blob = enc.encrypted_ref
    assert len(blob) > 12  # nonce + GCM tag minimum
    # The travelling blob must not carry the plaintext reference
    assert b"payTo" not in blob
    assert b"Voi" not in blob

    # Decapsulate with the private key
    recovered = decapsulate_payment_ref(enc, keys.kem_key)
    assert recovered == ref


def test_tampered_aead_blob_fails_closed():
    """Flipping a byte in the encrypted ref makes decapsulation fail."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    ref = {"scheme": "exact", "network": "algorand",
           "maxAmountRequired": "1", "payTo": "AGENT-XXXX",
           "asset": "Voi", "amount": "1"}
    msg = {"method": "tasks/send", "x402PaymentRef": ref}
    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=keys.kem_public_key,
        encrypt_payment_refs=True,
    )
    assert result.ok
    enc = result.encapsulated
    assert enc is not None
    tampered = bytes([enc.encrypted_ref[0] ^ 0xFF]) + enc.encrypted_ref[1:]
    bad = EncapsulatedPaymentRef(
        kem_ciphertext=enc.kem_ciphertext,
        encrypted_ref=tampered,
    )
    with pytest.raises(Exception):
        decapsulate_payment_ref(bad, keys.kem_key)


def test_encryption_disabled_skips_kem():
    """When encrypt_payment_refs=False, no encapsulation occurs."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    ref = {
        "scheme": "exact", "network": "algorand",
        "maxAmountRequired": "500000", "payTo": "AGENT-XXXX",
        "asset": "Voi", "amount": "500000",
    }
    msg = {"method": "tasks/send", "x402PaymentRef": ref}
    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=keys.kem_public_key,
        encrypt_payment_refs=False,
    )
    assert result.ok
    assert result.encapsulated is None


def test_kem_failure_is_fail_closed():
    """If KEM encapsulation fails, the result is a refusal, not a crash."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)
    ref = {
        "scheme": "exact", "network": "algorand",
        "maxAmountRequired": "500000", "payTo": "AGENT-XXXX",
        "asset": "Voi", "amount": "500000",
    }
    msg = {"method": "tasks/send", "x402PaymentRef": ref}

    class BadKEM:
        """A public key object that will cause encapsulation to fail."""
        def public_bytes(self):
            raise RuntimeError("simulated KEM failure")

    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=BadKEM(),
        encrypt_payment_refs=True,
    )
    assert not result.ok
    assert result.code == "REJECT_UNVERIFIED_PAYMENT"


# ── pqc_behaviour.py ────────────────────────────────────────────────────


def test_anonymous_rejected_is_rejected():
    """A rejected request with no cert is refused, never scored."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    result = tracker.observe_rejected(
        actor="anon", method="tasks/send", cert=None,
    )
    assert result is not None
    code, reason = result
    assert code == "REJECT_AUTH_BYPASS"
    assert "certificate" in reason


def test_valid_cert_allows_scoring():
    """A rejected request with a valid cert is scored by the tracker."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = _FakeCert(5, habitat)
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    # The tracker may return None (no escalation) or a tuple
    # Either way, it must NOT be REJECT_AUTH_BYPASS
    if result is not None:
        assert result[0] != "REJECT_AUTH_BYPASS"


def test_expired_cert_is_rejected():
    """A cert that expired before the current epoch is refused."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = _FakeCert(3, habitat, cert_epoch_end=4)
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    assert result is not None
    assert result[0] == "REJECT_EPOCH_EXPIRED"


def test_not_yet_valid_cert_is_rejected():
    """A cert issued for a future epoch is refused (lower bound)."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = _FakeCert(100, habitat)
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    assert result is not None
    assert result[0] == "REJECT_EPOCH_NOT_YET_VALID"


def test_bad_signature_is_rejected():
    """A cert whose verify() fails is refused as a signature failure."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = _FakeCert(5, habitat, valid=False)
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    assert result is not None
    assert result[0] == "REJECT_CERT_SIGNATURE"


def test_dict_cert_is_rejected():
    """A plain dict is data, not a credential — rejected, never trusted."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = {"cert_epoch": 5, "habitat_digest": habitat}
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    assert result is not None
    assert result[0] == "REJECT_CERT_REQUIRED"


def test_habitat_mismatch_is_rejected():
    """A cert for a different habitat is refused."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    cert = _FakeCert(5, bytes(32))
    result = tracker.observe_rejected(
        actor="agent-x", method="tasks/send", cert=cert,
    )
    assert result is not None
    assert result[0] == "REJECT_HABITAT_MISMATCH"


def test_allowed_request_not_cert_gated():
    """Allowed requests are scored without requiring a cert."""
    keys, habitat = _make_keys()
    tracker = _tracker(keys, habitat)
    result = tracker.observe_allowed(
        actor="agent-x", method="tasks/send",
    )
    # Should not be REJECT_AUTH_BYPASS (cert not required for allowed)
    if result is not None:
        assert result[0] != "REJECT_AUTH_BYPASS"


# ── pqc_proxy.py ────────────────────────────────────────────────────────


def _proxy_with_keys(keys, habitat):
    return TransparentFirewallProxy(
        "http://localhost:9999",
        _make_profile(keys, habitat),
        epoch_source=lambda: 5,
        habitat=habitat,
        classical_key=keys.classical_key,
        pqc_key=keys.pqc_key,
    )


def test_receipt_produced_on_gate_decision():
    """Every gate decision produces a signed receipt."""
    keys, habitat = _make_keys()
    # Use a dummy agent URL (won't actually be called for gate rejections)
    proxy = _proxy_with_keys(keys, habitat)

    request = {"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
               "params": {"task": {"id": "t1"}}}

    response = _run(proxy.handle(request, "agent-x"))

    # The response should contain a receipt
    assert "receipt" in response
    assert isinstance(response["receipt"], bytes)

    # The receipt should verify
    receipt = GateDecisionReceipt.decode(response["receipt"])
    assert receipt.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )


def test_reject_code_extracted_from_data_not_jsonrpc_code():
    """The receipt must carry the WAF code, never the generic -32000."""
    keys, habitat = _make_keys()
    proxy = _proxy_with_keys(keys, habitat)

    canned = {"jsonrpc": "2.0", "id": 1,
              "error": {"code": -32000, "message": "WAF: REJECT_SCHEMA",
                        "data": {"reject_code": "REJECT_SCHEMA",
                                 "detail": "bad params", "owasp": "A01"}}}

    async def _fake_parent(self, request, caller):
        return canned

    with mock.patch.object(FirewallProxy, "handle", _fake_parent):
        response = _run(proxy.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tasks/send"}, "agent-x"))

    receipt = GateDecisionReceipt.decode(response["receipt"])
    assert not receipt.decision
    assert receipt.reject_code == "REJECT_SCHEMA"


def test_reject_code_falls_back_to_unknown_when_data_absent():
    """An error without data.reject_code yields REJECT_UNKNOWN, not -32000."""
    keys, habitat = _make_keys()
    proxy = _proxy_with_keys(keys, habitat)

    canned = {"jsonrpc": "2.0", "id": 1,
              "error": {"code": -32601, "message": "Method not found"}}

    async def _fake_parent(self, request, caller):
        return canned

    with mock.patch.object(FirewallProxy, "handle", _fake_parent):
        response = _run(proxy.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tasks/send"}, "agent-x"))

    receipt = GateDecisionReceipt.decode(response["receipt"])
    assert not receipt.decision
    assert receipt.reject_code == "REJECT_UNKNOWN"


def test_no_keys_no_receipt():
    """Without signing keys, no receipt is produced."""
    keys, habitat = _make_keys()
    proxy = TransparentFirewallProxy(
        "http://localhost:9999",
        _make_profile(keys, habitat),
        # No classical_key or pqc_key
    )

    request = {"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
               "params": {"task": {"id": "t1"}}}

    response = _run(proxy.handle(request, "agent-x"))

    # No receipt key in the response
    assert "receipt" not in response


# ── Integration: keys + decision + payment ──────────────────────────────


def test_full_flow():
    """Keys -> profile -> receipt -> payment encapsulation all work together."""
    keys, habitat = _make_keys()
    profile = _make_profile(keys, habitat)

    # Decision receipt
    receipt = _issue(keys, habitat, profile)
    assert receipt.verify(
        classical_public_key=keys.classical_public_key,
        pqc_public_key=keys.pqc_public_key,
    )

    # Payment encapsulation
    ref = {
        "scheme": "exact", "network": "algorand",
        "maxAmountRequired": "2000000", "payTo": "AGENT-XXXX",
        "asset": "Voi", "amount": "2000000",
    }
    msg = {"method": "tasks/send", "x402PaymentRef": ref}
    result = check_payment_pqc(
        msg, profile,
        caller_kem_pk=keys.kem_public_key,
        encrypt_payment_refs=True,
    )
    assert result.ok
    assert result.encapsulated is not None

    recovered = decapsulate_payment_ref(result.encapsulated, keys.kem_key)
    assert recovered == ref
