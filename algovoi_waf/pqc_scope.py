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

import contextvars
from typing import Any, Mapping

from algovoi_waf.scope import ObjectScope, ScopeDecision, OBJECT_BEARING, MANDATORY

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
        # Context-local, not an instance attribute: with asyncio (or threads)
        # two callers' checks must never read each other's certificate chain.
        # A chain set here is visible only in the context that set it and is
        # consumed (cleared) by the next check() call in that context.
        self._caller_chain_var: contextvars.ContextVar = contextvars.ContextVar(
            f"algovoi_waf_pqc_caller_chain_{id(self)}", default=None)

    @property
    def _current_caller_chain(self):
        """The chain set for the next check() in this context (or None)."""
        return self._caller_chain_var.get()

    @_current_caller_chain.setter
    def _current_caller_chain(self, chain) -> None:
        self._caller_chain_var.set(chain)

    def check(
        self,
        caller: str,
        method: str,
        params: Mapping[str, Any],
    ) -> ScopeDecision:
        """Verify object access with PQC identity binding.

        Flow:
        1. Call base ObjectScope.check() for tenancy/store ownership
        2. Require caller to present a valid BubCert (caller_cert in context)
        3. Verify certificate chain using Bubble's verify_chain()
        4. Verify certificate habitat matches profile.habitat
        5. Verify certificate epoch covers current epoch (via verify_chain)
        6. Return combined decision

        Args:
            caller: The caller identity (must match certificate subject).
            method: The A2A method being invoked.
            params: The method parameters (may contain object id).

        Returns:
            ScopeDecision with ALLOW/DENY and reason.
        """
        # 1. Base tenancy/store check (API1 BOLA)
        base_decision = super().check(caller, method, params)
        if not base_decision.allowed:
            return base_decision

        # 2. Require caller certificate chain in request context
        # The caller's BubCert chain must be provided in the request context
        # (set_caller_chain) immediately before this call; it is consumed here
        # so one presentation cannot authorise a second, unrelated check.
        caller_chain = self._current_caller_chain
        self._caller_chain_var.set(None)
        if not caller_chain:
            return ScopeDecision(False, None, "certificate-required")

        # 3. Verify certificate chain using Bubble's proven primitive
        if verify_chain is None:
            return ScopeDecision(False, None, "pqc-unavailable")

        try:
            verified = verify_chain(
                chain=caller_chain,
                trust_anchors=self.ca.trust_anchors,
                epoch_source=self.epoch_source,
            )
        except BubCertError as e:
            return ScopeDecision(False, None, "invalid-certificate-chain")

        # 4. EXPLICIT habitat match: verified chain habitat must == profile habitat
        # verify_chain() enforces internal chain habitat uniformity (F5),
        # but does NOT compare against an expected external habitat.
        # This explicit check binds the caller to the WAF's chain context.
        if verified.get("habitat") != self.profile.habitat:
            return ScopeDecision(False, None, "foreign-or-absent")

        # 5. Epoch coverage is enforced inside verify_chain() (leaf + root era checks)
        # If we reach here, the cert is valid for the current epoch.

        # 6. Caller identity binding: verified subject must match caller
        if verified.get("subject_id") != caller:
            return ScopeDecision(False, None, "identity-mismatch")

        return ScopeDecision(True, base_decision.object_id, "allow")

    def set_caller_chain(self, chain: list[BubCert]) -> None:
        """Set the caller's certificate chain for the next check() call.

        This is called by the proxy layer after extracting the cert chain
        from the request metadata (e.g., from an Authorization header).  The
        chain is stored in a ``contextvars.ContextVar`` (context-local, so
        concurrent requests never share it) and consumed by the next
        ``check()`` in that context.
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