# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — PQC Object Scope Enforcement.

Extends ``ObjectScope`` with post-quantum cryptographic identity verification:
- Requires caller to present a valid BubCert chain
- Verifies certificate habitat matches the profile's habitat
- Verifies certificate epoch covers the current epoch
- Uses Bubble's proven ``verify_chain`` primitive for chain validation

This module composes with ``algovoi_bubble.bubble_pki.verify_chain`` and
``algovoi_bubble.chain_context`` for habitat binding.
"""

from __future__ import annotations

from typing import Any, Mapping

from algovoi_waf.scope import ObjectScope, ScopeDecision

# Type aliases for external dependencies
BubbleCA = Any
BubCert = Any
EpochSource = Any

# Import Bubble PQC primitives at module level for testability
try:
    from bubble_pki import verify_chain, BubCertError
except ImportError:
    verify_chain = None
    BubCertError = Exception


class PQCObjectScope(ObjectScope):
    """PQC-extended object scope enforcement.

    Adds BubCert-based identity verification on top of the base
    tenancy/store ownership checks. Every object-bearing method call
    must be accompanied by a valid caller certificate chain.

    Args:
        profile: The PQC firewall profile (provides habitat, CA, epoch source).
        ca: BubbleCA instance for verifying caller certificate chains.
        epoch_source: EpochSource providing the current authentic epoch.
        store: TaskStore instance for ownership checks.
    """

    def __init__(
        self,
        profile: Any,
        ca: BubbleCA,
        epoch_source: EpochSource,
        store: Any,
        object_bearing: Mapping[str, tuple[str, ...]] | None = None,
        mandatory: frozenset[str] | None = None,
        object_free: frozenset[str] | None = None,
    ) -> None:
        super().__init__(
            policy=profile,
            store=store,
            object_bearing=object_bearing,
            mandatory=mandatory,
            object_free=object_free,
        )
        self.profile = profile
        self.ca = ca
        self.epoch_source = epoch_source
        self._current_caller_chain: list[BubCert] | None = None

    def check(
        self,
        caller: str,
        method: str,
        params: Mapping[str, Any],
    ) -> ScopeDecision:
        """Verify object access with PQC identity binding.

        Flow:
        1. Consume the one-shot caller certificate chain set via set_caller_chain()
        2. Call base ObjectScope.check() for tenancy/store ownership
        3. Require caller to present a valid BubCert chain in request context
        4. Verify certificate chain using Bubble's verify_chain()
        5. Verify certificate habitat matches profile.habitat
        6. Verify certificate epoch covers current epoch (via verify_chain)
        7. Bind caller identity (verified subject must match caller) and return
           the combined decision

        Args:
            caller: The caller identity (must match certificate subject).
            method: The A2A method being invoked.
            params: The method parameters (may contain object id).

        Returns:
            ScopeDecision with ALLOW/DENY and reason.
        """
        # 1. Consume the one-shot caller certificate chain before any decision
        # path. The chain set via set_caller_chain() is consumed by exactly one
        # check() call, regardless of outcome, so a stale chain can never be
        # reused across requests.
        caller_chain = getattr(self, "_current_caller_chain", None)
        self._current_caller_chain = None

        # 2. Base tenancy/store check (API1 BOLA)
        base_decision = super().check(caller, method, params)
        if not base_decision.allowed:
            return base_decision

        # 3. Require caller certificate chain in request context
        # The caller's BubCert chain must be provided in the request metadata.
        if not caller_chain:
            return ScopeDecision(False, None, "certificate-required")

        # 4. Verify certificate chain using Bubble's proven primitive
        if verify_chain is None:
            return ScopeDecision(False, None, "pqc-unavailable")

        try:
            verified = verify_chain(
                chain=caller_chain,
                trust_anchors=self.ca.trust_anchors,
                epoch_source=self.epoch_source,
            )
        except BubCertError:
            return ScopeDecision(False, None, "invalid-certificate-chain")

        # 5. EXPLICIT habitat match: verified chain habitat must == profile habitat
        # verify_chain() enforces internal chain habitat uniformity (F5),
        # but does NOT compare against an expected external habitat.
        # This explicit check binds the caller to the WAF's chain context.
        # The reason is distinct from the base BOLA "foreign-or-absent" so
        # audit telemetry can tell habitat binding failures from ownership
        # failures apart.
        if verified.get("habitat") != self.profile.habitat:
            return ScopeDecision(False, None, "habitat-mismatch")

        # 6. Epoch coverage is enforced inside verify_chain() (leaf + root era checks)
        # If we reach here, the cert is valid for the current epoch.

        # 7. Caller identity binding: verified subject must match caller
        if verified.get("subject_id") != caller:
            return ScopeDecision(False, None, "identity-mismatch")

        return ScopeDecision(True, base_decision.object_id, "allow")

    def set_caller_chain(self, chain: list[BubCert]) -> None:
        """Set the caller's certificate chain for the next check() call.

        One-shot: the chain is consumed by the next check() call and a
        subsequent call without a fresh set_caller_chain() is refused with
        "certificate-required". Callers must not share a single scope
        instance across concurrent requests without synchronisation.

        This is called by the proxy layer after extracting the cert chain
        from the request metadata (e.g., from an Authorization header).
        """
        self._current_caller_chain = chain


def create_pqc_object_scope(
    profile: Any,
    ca: BubbleCA,
    epoch_source: EpochSource,
    store: Any,
    object_bearing: Mapping[str, tuple[str, ...]] | None = None,
    mandatory: frozenset[str] | None = None,
    object_free: frozenset[str] | None = None,
) -> PQCObjectScope:
    """Factory for PQCObjectScope with proper initialization."""
    return PQCObjectScope(
        profile=profile,
        ca=ca,
        epoch_source=epoch_source,
        store=store,
        object_bearing=object_bearing,
        mandatory=mandatory,
        object_free=object_free,
    )