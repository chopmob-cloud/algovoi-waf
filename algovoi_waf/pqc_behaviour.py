# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — PQC Actor Risk Tracker (Certificate-Gated Escalation).

Extends ``ActorRiskTracker`` with post-quantum cryptographic identity:

- Actor identity is a BubCert fingerprint, not just a caller string.
- Requires valid certificate for any observation that could escalate
  (burst, enumeration, ratio attacks).
- Verifies cert is current (epoch-bound) and matches the actor.
- Refuses actors who cannot prove current, valid PQC identity.

This prevents an attacker from using stolen task IDs or caller strings
without also presenting a valid, current, habitat-bound certificate.
"""

from __future__ import annotations

from typing import Any, Optional

from algovoi_waf.behaviour import ActorRiskTracker
from algovoi_waf.pqc_profile import (
    FirewallProfilePQC,
    PQCUnavailableError,
    _require_pqc_available,
)

# Lazy imports for Bubble PQC primitives
BubCert = Any
verify_chain = None
BubCertError = Exception

try:
    from bubble_pki import verify_chain, BubCertError
except ImportError:
    pass


class PQCActorRiskTracker(ActorRiskTracker):
    """PQC-extended actor risk tracker with certificate gating.

    Adds BubCert-based identity verification on top of the base
    behavioural tracking (burst, enumeration, ratio). Actors must
    present a valid certificate for any observation that could lead
    to escalation.

    Args:
        profile: The PQC-extended firewall profile (provides epoch_source,
                 ca_trust_anchor for cert verification).
        **kwargs: Passed to base ActorRiskTracker.
    """

    def __init__(self, profile: FirewallProfilePQC, **kwargs):
        super().__init__(**kwargs)
        self._profile = profile

    def observe(
        self,
        actor: str,
        method: str,
        *,
        rejected: bool,
        code: Optional[str] = None,
        now: Optional[float] = None,
        actor_cert: Optional[BubCert] = None,
    ) -> Optional[tuple[str, str]]:
        """Observe actor behaviour, requiring cert for escalation.

        Args:
            actor: The actor identifier (caller principal).
            method: A2A JSON-RPC method name.
            rejected: Whether this observation was rejected.
            code: Rejection code if rejected.
            now: Current time (default: time.time()).
            actor_cert: The actor's BubCert (required for rejected requests).

        Returns:
            None if the observation is allowed, or (code, detail) if
            the actor should be escalated/blocked.

        Raises:
            PQCUnavailableError: If ML-DSA-65 is not available (I10).
        """
        _require_pqc_available()

        # Require valid cert for any observation that could escalate.
        # The observation is STILL recorded in the base tracker before the
        # refusal: otherwise an actor could dodge the burst/enumeration/ratio
        # counters simply by omitting its certificate.
        if rejected and actor_cert is None:
            super().observe(actor, method, rejected=rejected, code=code, now=now)
            return (
                "REJECT_AUTH_BYPASS",
                "pqc-identity-required-for-rejected-request",
            )

        # If cert provided, verify it's current and matches actor
        if actor_cert is not None:
            try:
                verified = verify_chain(
                    [actor_cert],
                    epoch_source=self._profile.epoch_source,
                    trust_anchors=[self._profile.ca_trust_anchor],
                )
                if verified["subject_id"] != actor:
                    return ("REJECT_AUTH_BYPASS", "pqc-identity-mismatch")
            except BubCertError:
                return ("REJECT_AUTH_BYPASS", "pqc-identity-invalid")
            except Exception as e:
                return ("REJECT_AUTH_BYPASS", f"pqc-cert-verification-error: {e}")

        # Delegate to base tracker
        return super().observe(actor, method, rejected=rejected, code=code, now=now)