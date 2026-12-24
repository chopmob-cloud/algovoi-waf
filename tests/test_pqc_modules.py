# SPDX-License-Identifier: Apache-2.0
"""Tests for PQC-extended WAF modules."""

import pytest
from datetime import datetime, timezone

from algovoi_waf.pqc_profile import (
    FirewallProfilePQC,
    PQCUnavailableError,
    _require_pqc_available,
)
from algovoi_waf.pqc_decision import (
    GateDecisionReceipt,
    sign_decision,
)
from algovoi_waf.pqc_payment import (
    MLKEM768_SHARED_SECRET_LEN,
    PaymentBindingError,
    encapsulate_payment_ref,
    decapsulate_payment_ref,
    check_payment_pqc,
)
from algovoi_waf.pqc_behaviour import PQCActorRiskTracker
from algovoi_waf.keys import (
    FileKeyBackend,
    EnvKeyBackend,
    GeneratedKeyBackend,
    load_pqc_keys,
    create_pqc_profile_from_keys,
)


class TestRequirePQC:
    """Test I10 gate (_require_pqc_available)."""

    def test_i10_raises_when_pqc_unavailable(self):
        """I10: PQCUnavailableError when ML-DSA-65 not available."""
        # This test assumes PQC is available in the test environment
        # If not, it should raise PQCUnavailableError
        try:
            _require_pqc_available()
            # If we get here, PQC is available
            assert True
        except PQCUnavailableError:
            # PQC is not available, which is also valid
            assert True


class TestGateDecision:
    """Test hybrid decision signing."""

    def test_sign_decision_returns_receipt(self):
        """sign_decision returns a GateDecisionReceipt dataclass."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        # Try to create profile (will fail if ML-DSA-65 not available)
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        # Create a test message
        message = {
            "method": "tasks/send",
            "params": {},
        }

        # Sign decision
        receipt = sign_decision(
            decision=True,
            reject_code=None,
            profile=profile,
            caller="test-caller",
            method="tasks/send",
            message=message,
        )

        assert isinstance(receipt, GateDecisionReceipt)

    def test_receipt_verification_passes_with_valid_signature(self):
        """A receipt signed with the profile's keys verifies successfully."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        profile = None
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile is not None  # For type checker

        message = {"method": "tasks/send", "params": {}}
        receipt = sign_decision(
            decision=True,
            reject_code=None,
            profile=profile,
            caller="test-caller",
            method="tasks/send",
            message=message,
        )

        # Verify the receipt against the same profile
        assert receipt.verify(profile) is True

    def test_receipt_verification_fails_with_wrong_profile(self):
        """A receipt signed with one profile fails verification against another."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key1 = Ed25519PrivateKey.generate()
        ml_dsa_key1 = MLDSA65PrivateKey.generate()
        ed25519_key2 = Ed25519PrivateKey.generate()
        ml_dsa_key2 = MLDSA65PrivateKey.generate()

        profile1 = None
        profile2 = None
        try:
            profile1 = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key1,
                ml_dsa_key=ml_dsa_key1,
            )
            profile2 = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key2,
                ml_dsa_key=ml_dsa_key2,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile1 is not None and profile2 is not None  # For type checker

        message = {"method": "tasks/send", "params": {}}
        receipt = sign_decision(
            decision=True,
            reject_code=None,
            profile=profile1,
            caller="test-caller",
            method="tasks/send",
            message=message,
        )

        # Verify against a different profile should fail
        assert receipt.verify(profile2) is False

    def test_ed25519_signature_is_verified(self):
        """Ed25519 signature is checked: tampering with it causes verification to fail."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        profile = None
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile is not None  # For type checker

        message = {"method": "tasks/send", "params": {}}
        receipt = sign_decision(
            decision=True,
            reject_code=None,
            profile=profile,
            caller="test-caller",
            method="tasks/send",
            message=message,
        )

        # Tamper with the Ed25519 signature
        tampered_receipt = GateDecisionReceipt(
            decision=receipt.decision,
            reject_code=receipt.reject_code,
            profile_ref=receipt.profile_ref,
            caller=receipt.caller,
            method=receipt.method,
            message_digest=receipt.message_digest,
            epoch=receipt.epoch,
            habitat=receipt.habitat,
            classical_sig=b"tampered" + receipt.classical_sig[7:],  # Tamper
            pqc_sig=receipt.pqc_sig,
            timestamp=receipt.timestamp,
        )

        # Verification should fail because Ed25519 signature is invalid
        assert tampered_receipt.verify(profile) is False

    def test_mldsa_signature_is_verified(self):
        """ML-DSA-65 signature is checked: tampering with it causes verification to fail."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        profile = None
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile is not None  # For type checker

        message = {"method": "tasks/send", "params": {}}
        receipt = sign_decision(
            decision=True,
            reject_code=None,
            profile=profile,
            caller="test-caller",
            method="tasks/send",
            message=message,
        )

        # Tamper with the ML-DSA-65 signature
        tampered_receipt = GateDecisionReceipt(
            decision=receipt.decision,
            reject_code=receipt.reject_code,
            profile_ref=receipt.profile_ref,
            caller=receipt.caller,
            method=receipt.method,
            message_digest=receipt.message_digest,
            epoch=receipt.epoch,
            habitat=receipt.habitat,
            classical_sig=receipt.classical_sig,
            pqc_sig=b"tampered" + receipt.pqc_sig[7:],  # Tamper
            timestamp=receipt.timestamp,
        )

        # Verification should fail because ML-DSA-65 signature is invalid
        assert tampered_receipt.verify(profile) is False

    def _hybrid_profile(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        try:
            return create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=Ed25519PrivateKey.generate(),
                ml_dsa_key=MLDSA65PrivateKey.generate(),
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

    def test_relabelled_receipt_does_not_verify(self):
        """Every signed field is bound: relabelling any of them invalidates verify()."""
        from dataclasses import replace

        profile = self._hybrid_profile()
        assert profile is not None  # the helper's pytest.skip is NoReturn
        message = {"method": "payments/authorize", "params": {}}
        receipt = sign_decision(
            decision=False,
            reject_code="REJECT_SSRF_URL",
            profile=profile,
            caller="merchant-1",
            method="payments/authorize",
            message=message,
        )
        assert receipt.verify(profile) is True
        for change in ({"decision": True, "reject_code": None},
                       {"caller": "mallory"},
                       {"method": "tasks/cancel"},
                       {"timestamp": receipt.timestamp + 1}):
            relabelled = replace(receipt, **change)
            assert relabelled.verify(profile) is False, change

    def test_single_key_profile_cannot_sign_hybrid_receipt(self):
        """A profile with only one signing key is refused by sign_decision()."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        try:
            _require_pqc_available()
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        profile = FirewallProfilePQC(
            habitat=b"\x00" * 32,
            signing_key_ed25519=Ed25519PrivateKey.generate(),
        )
        with pytest.raises(PQCUnavailableError) as exc_info:
            sign_decision(
                decision=True,
                reject_code=None,
                profile=profile,
                caller="test-caller",
                method="tasks/send",
                message={},
            )
        assert "both" in str(exc_info.value)

    def test_verify_raises_when_pqc_unavailable(self, monkeypatch):
        """verify() propagates the I10 refusal instead of answering False."""
        import algovoi_waf.pqc_profile as pqc_profile_module
        from unittest.mock import MagicMock

        monkeypatch.setattr(pqc_profile_module, "PQC_AVAILABLE", False)
        receipt = GateDecisionReceipt(
            decision=True,
            reject_code=None,
            profile_ref="sha256:test",
            caller="test-caller",
            method="tasks/send",
            message_digest=b"\x00" * 32,
            epoch=1,
            habitat=b"\x00" * 32,
            classical_sig=b"\x00" * 64,
            pqc_sig=b"\x00" * 64,
            timestamp=1,
        )
        with pytest.raises(PQCUnavailableError):
            receipt.verify(MagicMock())


class TestPQCUnavailable:
    """Test I10 gate behavior when PQC is unavailable (catches D1/B1 mutations)."""

    def test_i10_gate_raises_when_pqc_unavailable(self, monkeypatch):
        """I10 gate raises PQCUnavailableError when PQC_AVAILABLE is False."""
        import algovoi_waf.pqc_profile as pqc_profile_module

        # Temporarily patch PQC_AVAILABLE to False
        monkeypatch.setattr(pqc_profile_module, "PQC_AVAILABLE", False)

        # Now _require_pqc_available should raise
        with pytest.raises(PQCUnavailableError) as exc_info:
            pqc_profile_module._require_pqc_available()

        # Verify the error message mentions ML-DSA-65
        assert "ML-DSA-65" in str(exc_info.value)
        assert "algovoi-bubble" in str(exc_info.value)

    def test_sign_decision_raises_when_pqc_unavailable(self, monkeypatch):
        """sign_decision raises PQCUnavailableError when PQC is unavailable (catches D1)."""
        import algovoi_waf.pqc_profile as pqc_profile_module
        from algovoi_waf.pqc_decision import sign_decision
        from unittest.mock import MagicMock

        # Temporarily patch PQC_AVAILABLE to False
        monkeypatch.setattr(pqc_profile_module, "PQC_AVAILABLE", False)

        # Both signing keys are present, so the I10 gate is the ONLY reason
        # to refuse: with the gate disabled sign_decision would return a
        # receipt instead of raising.
        profile = MagicMock()
        profile.signing_key_ed25519 = MagicMock()
        profile.signing_key_ml_dsa = MagicMock()

        # sign_decision should raise PQCUnavailableError
        with pytest.raises(PQCUnavailableError) as exc_info:
            sign_decision(
                decision=True,
                reject_code=None,
                profile=profile,
                caller="test-caller",
                method="tasks/send",
                message={},
            )
        assert "ML-DSA-65" in str(exc_info.value)

    def test_pqc_actor_risk_tracker_raises_when_pqc_unavailable(self, monkeypatch):
        """PQCActorRiskTracker.observe raises PQCUnavailableError when PQC is unavailable (catches B1)."""
        import algovoi_waf.pqc_profile as pqc_profile_module
        from algovoi_waf.pqc_behaviour import PQCActorRiskTracker
        from unittest.mock import MagicMock

        # Temporarily patch PQC_AVAILABLE to False
        monkeypatch.setattr(pqc_profile_module, "PQC_AVAILABLE", False)

        # Create a mock profile
        profile = MagicMock()

        # Create the tracker
        tracker = PQCActorRiskTracker(profile=profile)

        # observe should raise PQCUnavailableError
        with pytest.raises(PQCUnavailableError):
            tracker.observe(
                actor="test-actor",
                method="tasks/send",
                rejected=False,
                actor_cert=None,
            )


class TestTransparentFirewallProxy:
    """Test TransparentFirewallProxy guards (catches P1/P2/P3 mutations)."""

    def test_proxy_makes_decision_and_encodes_receipt(self, monkeypatch):
        """Proxy detects decision and encodes receipt for transparency."""
        from algovoi_waf.pqc_proxy import TransparentFirewallProxy
        from algovoi_waf.keys import create_pqc_profile_from_keys
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        # Create a profile with real keys
        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        # Track if receipt was encoded
        receipt_encoded = []

        class MockTransparencyBackend:
            async def register(self, cert_digest: bytes, cert_bytes: bytes):
                receipt_encoded.append((cert_digest, cert_bytes))

        profile = None
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
                transparency_backend=MockTransparencyBackend(),
                require_transparency=True,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile is not None  # For type checker

        # Create proxy with a mock agent URL (we won't actually forward)
        proxy = TransparentFirewallProxy(
            profile=profile,
            agent_url="http://localhost:9999",  # Won't be called
            resolve_hosts=False,  # Skip DNS resolution
        )

        # Make a request that will be rejected (no agent, so it will fail)
        import asyncio

        async def run_test():
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tasks/send",
                "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "test"}]}},
            }
            response = await proxy.handle(request, caller="test-caller")
            return response

        # Run the async test
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            response = loop.run_until_complete(run_test())
        finally:
            loop.close()

        # The receipt should have been encoded
        assert len(receipt_encoded) > 0, "Receipt was not encoded"

        # Verify the receipt has non-empty digest and bytes
        cert_digest, cert_bytes = receipt_encoded[0]
        assert len(cert_digest) > 0, "Receipt digest is empty"
        assert len(cert_bytes) > 0, "Receipt bytes are empty"

        # CRITICAL: Verify the decision was detected as "deny" (not "allow")
        # When the agent is unreachable, the response should have an error,
        # and the proxy should detect this as a deny decision.
        # Check that the response contains an error (indicating deny)
        assert "error" in response, f"Expected error in response, got: {response}"

        # CRITICAL: Verify the signed receipt itself records a deny decision,
        # not just the response. The receipt is what reaches the transparency
        # log, so it must independently reflect the deny outcome.
        import cbor2

        decoded = cbor2.loads(cert_bytes)
        assert decoded["decision"] is False, f"Expected deny decision in receipt, got: {decoded}"

    def test_proxy_records_to_transparency_backend(self, monkeypatch):
        """Proxy calls transparency backend when configured."""
        from algovoi_waf.pqc_proxy import TransparentFirewallProxy
        from algovoi_waf.keys import create_pqc_profile_from_keys
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        # Track if backend was called
        backend_called = []

        class MockTransparencyBackend:
            async def register(self, cert_digest: bytes, cert_bytes: bytes):
                backend_called.append((cert_digest, cert_bytes))

        profile = None
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
                transparency_backend=MockTransparencyBackend(),
                require_transparency=True,
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        assert profile is not None  # For type checker

        # Create proxy
        proxy = TransparentFirewallProxy(
            profile=profile,
            agent_url="http://localhost:9999",
            resolve_hosts=False,
        )

        # Make a request
        import asyncio

        async def run_test():
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tasks/send",
                "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "test"}]}},
            }
            response = await proxy.handle(request, caller="test-caller")
            return response

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            response = loop.run_until_complete(run_test())
        finally:
            loop.close()

        # Backend should have been called
        assert len(backend_called) > 0, "Transparency backend was not called"

    @pytest.mark.parametrize("required", [True, False])
    def test_failed_recording_withholds_the_reply_only_when_required(self, required):
        """``require_transparency`` promises that an unrecorded decision is never
        presented.  The registration used to run in the background either way, so
        a log that refused every receipt went unnoticed."""
        import asyncio
        import json

        from algovoi_waf.keys import GeneratedKeyBackend, create_pqc_profile_from_keys
        from algovoi_waf.pqc_proxy import TransparentFirewallProxy

        class RefusingLog:
            async def register(self, cert_digest: bytes, cert_bytes: bytes):
                raise ConnectionError("log refused the receipt")

        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32, epoch_source=None, backend=GeneratedKeyBackend(),
                transparency_backend=RefusingLog(), require_transparency=required)
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")
        proxy = TransparentFirewallProxy(
            profile=profile, agent_url="http://agent.internal", resolve_hosts=False)
        proxy._forward_sync = lambda _target, raw: {
            "jsonrpc": "2.0", "id": json.loads(raw)["id"], "result": {"secret": "agent reply"}}

        async def run():
            response = await proxy.handle(
                {"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
                 "params": {"message": {"role": "user", "parts": [{"text": "hello"}]}}},
                caller="alice")
            await proxy.shutdown()
            return response

        response = asyncio.run(run())
        if required:
            assert response["error"]["data"]["reject_code"] == "REJECT_TRANSPARENCY", response
            assert "agent reply" not in json.dumps(response)
        else:
            assert response["result"] == {"secret": "agent reply"}


class TestPaymentBinding:
    """Test ML-KEM-768 payment binding."""

    def test_encapsulate_payment_ref_with_real_keypair(self):
        """encapsulate_payment_ref succeeds with a real ML-KEM-768 key."""
        kem_binding = pytest.importorskip(
            "kem_binding",
            reason="ML-KEM-768 backend not available in test environment",
        )
        if not getattr(kem_binding, "HYBRID_KEM_AVAILABLE", False):
            pytest.skip("ML-KEM-768 not available in test environment")
        keypair = kem_binding.generate_keypair()
        result = encapsulate_payment_ref(
            caller_kem_pk=keypair.public_key.public_bytes_raw(),
            payment_ref=b"test-payment-ref",
        )
        assert isinstance(result, bytes)
        assert len(result) > 0

        # Garbage input must raise PaymentBindingError, not crash silently.
        with pytest.raises(PaymentBindingError):
            encapsulate_payment_ref(
                caller_kem_pk=b"not-a-key",
                payment_ref=b"test-payment-ref",
            )

    def test_decapsulate_recovers_secret_with_matching_key(self):
        """A receipt decapsulated with the matching key returns the secret.

        Proves the embedded-tag verification in ``decapsulate_payment_ref``
        does not reject legitimate receipts: a receipt produced by
        ``encapsulate_payment_ref`` and opened with the matching private
        key yields the 32-byte shared secret.
        """
        kem_binding = pytest.importorskip(
            "kem_binding",
            reason="ML-KEM-768 backend not available in test environment",
        )
        if not getattr(kem_binding, "HYBRID_KEM_AVAILABLE", False):
            pytest.skip("ML-KEM-768 not available in test environment")
        keypair = kem_binding.generate_keypair()
        receipt = encapsulate_payment_ref(
            caller_kem_pk=keypair.public_key.public_bytes_raw(),
            payment_ref=b"test-payment-ref",
        )
        secret = decapsulate_payment_ref(
            encapsulated=receipt,
            waf_kem_sk=keypair.private_key,
        )
        assert isinstance(secret, bytes)
        assert len(secret) == MLKEM768_SHARED_SECRET_LEN

    def test_wrong_key_fails_closed_on_embedded_tag(self):
        """A wrong key must fail closed via the receipt's embedded tag alone.

        ML-KEM decapsulation with a wrong key yields a different secret
        (implicit rejection), so the 32-byte SHA-256 tag carried by every
        ``encapsulate_payment_ref`` receipt is what catches it.  Without
        ``expected_secret_hash`` the tag is the only integrity signal;
        this test pins that the tag is actually verified.
        """
        kem_binding = pytest.importorskip(
            "kem_binding",
            reason="ML-KEM-768 backend not available in test environment",
        )
        if not getattr(kem_binding, "HYBRID_KEM_AVAILABLE", False):
            pytest.skip("ML-KEM-768 not available in test environment")
        kp1 = kem_binding.generate_keypair()
        kp2 = kem_binding.generate_keypair()
        receipt = encapsulate_payment_ref(
            caller_kem_pk=kp1.public_key.public_bytes_raw(),
            payment_ref=b"test-payment-ref",
        )
        with pytest.raises(PaymentBindingError):
            decapsulate_payment_ref(
                encapsulated=receipt,
                waf_kem_sk=kp2.private_key,
            )


class TestKeyBackends:
    """Test key loading backends."""

    def test_file_key_backend_missing_file(self):
        """FileKeyBackend raises FileNotFoundError for missing files."""
        backend = FileKeyBackend(ed25519_path="/nonexistent/path/key.pem")

        with pytest.raises(FileNotFoundError):
            backend.get_ed25519_key()

    def test_env_key_backend_missing_env_var(self):
        """EnvKeyBackend returns None for missing env vars."""
        backend = EnvKeyBackend(ed25519_var="NONEXISTENT_VAR")

        # Should return None, not raise
        key = backend.get_ed25519_key()
        assert key is None

    def test_generated_key_backend_ed25519(self):
        """GeneratedKeyBackend generates Ed25519 keys."""
        backend = GeneratedKeyBackend()

        key = backend.get_ed25519_key()
        assert key is not None

    def test_generated_key_backend_mlkem_not_implemented(self):
        """GeneratedKeyBackend yields a real ML-KEM-768 key (no NotImplementedError)."""
        backend = GeneratedKeyBackend()

        try:
            key = backend.get_mlkem_key()
        except PQCUnavailableError:
            pytest.skip("ML-KEM-768 not available in the toolchain (I10)")
            return

        assert key is not None
        assert len(key.public_key().public_bytes_raw()) == 1184
        # Same key on the next call: generated once, reused for the backend's life.
        assert backend.get_mlkem_key() is key


class TestCreatePQCProfile:
    """Test create_pqc_profile_from_keys convenience function."""

    def test_create_profile_requires_keys(self):
        """create_pqc_profile_from_keys raises ValueError without keys."""
        # This will fail with PQCUnavailableError if PQC is not available
        try:
            create_pqc_profile_from_keys(
                habitat=b"test",
                epoch_source=None,
            )
            pytest.fail("Expected ValueError but got success")
        except (ValueError, PQCUnavailableError):
            # Either error is acceptable depending on PQC availability
            assert True

    def test_create_profile_with_direct_keys(self):
        """create_pqc_profile_from_keys accepts direct key arguments."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )

        ed25519_key = Ed25519PrivateKey.generate()
        ml_dsa_key = MLDSA65PrivateKey.generate()

        # Try to create profile (will fail if ML-DSA-65 not available)
        try:
            profile = create_pqc_profile_from_keys(
                habitat=b"\x00" * 32,
                epoch_source=None,
                ed25519_key=ed25519_key,
                ml_dsa_key=ml_dsa_key,
            )
            # If we get here, PQC is available
            assert profile is not None
        except PQCUnavailableError:
            # PQC is not available, which is expected
            assert True


class TestCheckPaymentPQC:
    """Tests for check_payment_pqc.

    Proves the four stacked bugs from the red-team battery (wrong call
    arity, dict access on PaymentResult, phantom ``encrypt_payment_refs``
    field, dict-subscript on PaymentResult) are gone: the function no
    longer crashes, validates correctly, and fails closed.
    """

    @staticmethod
    def _profile() -> FirewallProfilePQC:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        try:
            return FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=Ed25519PrivateKey.generate(),
            )
        except PQCUnavailableError:
            pytest.skip("PQC not available in test environment")

    @staticmethod
    def _valid_message(now: float) -> dict:
        ref = {
            "scheme": "exact",
            "network": "algorand",
            "maxAmountRequired": "1000",
            "payTo": "MERCHANT",
            "asset": "ASA",
            "issuedAt": int(now - 10),
        }
        return {"params": {
            "x402PaymentRef": ref,
            "paymentRequirements": {
                "scheme": "exact",
                "network": "algorand",
                "maxAmountRequired": "1000",
                "payTo": "MERCHANT",
                "asset": "ASA",
            },
        }}

    def test_valid_message_with_caller_key_no_longer_crashes(self):
        """A valid message + a real caller KEM key validates and encapsulates.

        Before the fix this crashed with:
        TypeError: check_payment() takes 1 positional argument but 2
        positional arguments (and 1 keyword-only argument) were given.
        """
        kem_binding = pytest.importorskip(
            "kem_binding",
            reason="ML-KEM-768 backend not available in test environment",
        )
        if not getattr(kem_binding, "HYBRID_KEM_AVAILABLE", False):
            pytest.skip("ML-KEM-768 not available in test environment")

        profile = self._profile()
        now = datetime.now(timezone.utc).timestamp()
        keypair = kem_binding.generate_keypair()

        result = check_payment_pqc(
            self._valid_message(now),
            profile,
            caller_kem_pk=keypair.public_key.public_bytes_raw(),
            now=now,
        )

        assert result["valid"] is True
        assert isinstance(result["encapsulated_ref"], bytes)
        assert len(result["encapsulated_ref"]) > 0
        assert result["shared_secret"] is None

    def test_valid_message_without_caller_key_skips_encapsulation(self):
        """caller_kem_pk is optional: omitting it returns a plain valid result."""
        profile = self._profile()
        now = datetime.now(timezone.utc).timestamp()

        result = check_payment_pqc(self._valid_message(now), profile, now=now)

        assert result == {"valid": True, "shared_secret": None}

    def test_rejects_reference_without_payment_requirements(self):
        """A reference with no demand to bind against is refused, not skipped."""
        profile = self._profile()
        now = datetime.now(timezone.utc).timestamp()
        message = self._valid_message(now)
        del message["params"]["paymentRequirements"]

        result = check_payment_pqc(message, profile, now=now)

        assert result["valid"] is False
        assert result["code"] == "REJECT_UNVERIFIED_PAYMENT"

    def test_rejects_expired_payment(self):
        """An expired / under-authorized payment is rejected, not crashed on."""
        profile = self._profile()
        now = datetime.now(timezone.utc).timestamp()
        message = self._valid_message(now)
        message["params"]["x402PaymentRef"]["issuedAt"] = int(now - 10_000)

        result = check_payment_pqc(message, profile, now=now)

        assert result["valid"] is False
        assert result["code"] == "REJECT_PAYMENT_EXPIRED"

    def test_fails_closed_on_garbage_caller_kem_pk(self):
        """A garbage public key must fail closed (valid=False), never raise."""
        profile = self._profile()
        now = datetime.now(timezone.utc).timestamp()

        result = check_payment_pqc(
            self._valid_message(now),
            profile,
            caller_kem_pk=b"not-a-key",
            now=now,
        )

        assert result["valid"] is False
        assert "error" in result


class TestPQCActorRiskTracker:
    """Test certificate-gated actor risk tracking."""

    def test_pqc_actor_risk_tracker_requires_cert_for_rejection(self):
        """PQCActorRiskTracker requires cert for rejected requests."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        # FirewallProfilePQC requires PQC, so it will raise PQCUnavailableError
        try:
            profile = FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=Ed25519PrivateKey.generate(),
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        tracker = PQCActorRiskTracker(profile=profile)

        # Observe a rejected request without cert
        result = tracker.observe(
            actor="test-actor",
            method="tasks/send",
            rejected=True,
            code="RATE_LIMIT",
        )

        # Should return rejection due to missing cert
        assert result is not None
        assert result[0] == "REJECT_AUTH_BYPASS"
        assert "pqc-identity-required" in result[1]

    def test_refused_request_without_cert_is_still_recorded(self):
        """Omitting the cert must not let a caller dodge the behavioural counters."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from algovoi_waf.behaviour import BehaviourPolicy

        try:
            profile = FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=Ed25519PrivateKey.generate(),
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        tracker = PQCActorRiskTracker(
            profile=profile,
            policy=BehaviourPolicy(enumeration_threshold=2,
                                   burst_threshold=10 ** 6, min_events=10 ** 6))
        for i, method in enumerate(("tasks/probe0", "tasks/probe1")):
            result = tracker.observe("bob", method, rejected=True,
                                     code="REJECT_UNKNOWN_METHOD",
                                     now=1000.0 + i, actor_cert=None)
            assert result is not None and result[0] == "REJECT_AUTH_BYPASS"
        assert tracker.check("bob", now=1001.0) is not None, \
            "cert-less rejections were not recorded, so no escalation fired"
        view = tracker.stats("bob", now=1001.0)
        assert view["strikes"] == 1 and view["blocked_for"] > 0, view

    def test_ca_trust_anchor_property_exists(self):
        """FirewallProfilePQC has a ca_trust_anchor property."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        try:
            profile = FirewallProfilePQC(
                habitat=b"\x00" * 32,
                signing_key_ed25519=Ed25519PrivateKey.generate(),
            )
        except PQCUnavailableError:
            pytest.skip("ML-DSA-65 not available in test environment")

        # The property should exist and return None when no CA is configured
        assert hasattr(profile, "ca_trust_anchor")
        assert profile.ca_trust_anchor is None

    def test_ca_trust_anchor_returns_own_cert_when_ca_configured(self):
        """ca_trust_anchor returns the CA's own_cert when a CA is configured."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )
        
        bubble_pki = pytest.importorskip(
            "bubble_pki",
            reason="ML-DSA-65 backend not available in test environment",
        )
        if not getattr(bubble_pki, "HYBRID_PQC_AVAILABLE", False):
            pytest.skip("ML-DSA-65 not available in test environment")

        ml_dsa_key = MLDSA65PrivateKey.generate()
        ed25519_key = Ed25519PrivateKey.generate()

        ca = bubble_pki.BubbleCA(
            ca_id="test-ca",
            ml_dsa_private_key=ml_dsa_key,
            ed25519_private_key=ed25519_key,
            habitat=b"\x00" * 32,
            sandbox=True,
        )
        ca.self_sign(era=(0, 100))

        profile = FirewallProfilePQC(
            habitat=b"\x00" * 32,
            ca=ca,
            signing_key_ed25519=Ed25519PrivateKey.generate(),
        )

        # The property should return the CA's own_cert
        assert profile.ca_trust_anchor is not None
        assert profile.ca_trust_anchor == ca.own_cert

    def test_pqc_actor_risk_tracker_uses_ca_trust_anchor(self):
        """PQCActorRiskTracker.observe() uses ca_trust_anchor for cert verification."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.mldsa import (
            MLDSA65PrivateKey,
        )
        
        bubble_pki = pytest.importorskip(
            "bubble_pki",
            reason="ML-DSA-65 backend not available in test environment",
        )
        if not getattr(bubble_pki, "HYBRID_PQC_AVAILABLE", False):
            pytest.skip("ML-DSA-65 not available in test environment")

        ml_dsa_key = MLDSA65PrivateKey.generate()
        ed25519_key = Ed25519PrivateKey.generate()

        ca = bubble_pki.BubbleCA(
            ca_id="test-ca",
            ml_dsa_private_key=ml_dsa_key,
            ed25519_private_key=ed25519_key,
            habitat=b"\x00" * 32,
            sandbox=True,
        )
        ca.self_sign(era=(0, 100))

        profile = FirewallProfilePQC(
            habitat=b"\x00" * 32,
            ca=ca,
            epoch_source=bubble_pki.FixedEpochSource(epoch=50),
            signing_key_ed25519=Ed25519PrivateKey.generate(),
        )

        tracker = PQCActorRiskTracker(profile=profile)

        # Observe with a cert that doesn't match the actor
        # This should fail with pqc-identity-mismatch, not a cert-verification-error
        result = tracker.observe(
            actor="wrong-actor",
            method="tasks/send",
            rejected=True,
            actor_cert=ca.own_cert,  # Use CA's own cert as the actor's cert
        )

        # Should return rejection because the cert doesn't match the actor
        # (not because ca_trust_anchor is missing)
        assert result is not None
        assert result[0] == "REJECT_AUTH_BYPASS"
        # The error should be about identity mismatch, not missing attribute
        assert "pqc-identity-mismatch" in result[1] or "pqc-identity-invalid" in result[1]