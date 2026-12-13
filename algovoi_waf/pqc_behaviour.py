# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Certificate-Gated Behavioural Risk Scoring.

Extends the classical ``ActorRiskTracker`` so that rejected requests can
only be scored when the caller presents a valid Bubble certificate whose
epoch covers the current epoch and whose habitat matches the WAF profile.
A caller without a valid certificate is rejected outright (auth bypass),
never silently scored.

Mutation guard:
- Cert-required guard: disable the cert requirement -> anonymous rejected
  requests are scored instead of rejected, breaking the security property.
  The mutation check proves this is caught.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional

from algovoi_waf.behaviour import ActorRiskTracker


@dataclass(frozen=True)
class CertVerificationResult:
    """Outcome of verifying a caller's certificate against the WAF profile."""

    ok: bool
    code: str
    reason: str

    def __bool__(self) -> bool:
        return self.ok


def verify_caller_cert(
    cert: Any,
    *,
    profile: Any,
    epoch: int,
    habitat: bytes,
) -> CertVerificationResult:
    """Check that *cert* is valid, epoch-current, and habitat-bound.

    A certificate is only a credential if it can be cryptographically
    verified: any cert exposing a callable ``verify()`` is invoked here
    (fail-closed on exception or falsy result).  Plain dicts are DATA,
    not credentials — anyone can construct one — so they are rejected
    rather than trusted.  This keeps the module testable (tests supply a
    small object whose ``verify()`` returns True/False) without requiring
    ``bubble_pki`` at import time.

    Args:
        cert: A certificate object.  Must expose a callable ``verify()``
            plus ``cert_epoch`` / ``habitat_digest`` attributes (or dict
            equivalents, which are only read AFTER verify() succeeds).
        profile: FirewallProfilePQC (provides the trust anchor).
        epoch: Current epoch (cert must cover this).
        habitat: 32-byte chain habitat digest (cert must match).

    Returns:
        CertVerificationResult with ok=True if the cert passes all checks.
    """
    # Cryptographic authentication first: a cert that cannot be verified
    # is not a credential, no matter what fields it carries.
    verifier = getattr(cert, "verify", None)
    if callable(verifier):
        try:
            sig_ok = bool(verifier())
        except Exception:
            sig_ok = False
        if not sig_ok:
            return CertVerificationResult(
                ok=False, code="REJECT_CERT_SIGNATURE",
                reason="certificate signature verification failed",
            )
    elif isinstance(cert, dict):
        return CertVerificationResult(
            ok=False, code="REJECT_CERT_REQUIRED",
            reason="plain dict is not a signed credential; "
                   "cert must expose a callable verify()",
        )
    else:
        return CertVerificationResult(
            ok=False, code="REJECT_CERT_REQUIRED",
            reason="certificate does not expose a callable verify()",
        )

    # Extract epoch and habitat from the cert (duck-typed for testability)
    if isinstance(cert, dict):
        cert_epoch = cert.get("cert_epoch")
        cert_habitat = cert.get("habitat_digest")
    else:
        cert_epoch = getattr(cert, "cert_epoch", None)
        cert_habitat = getattr(cert, "habitat_digest", None)

    if cert_epoch is None:
        return CertVerificationResult(
            ok=False, code="REJECT_CERT_REQUIRED",
            reason="certificate does not carry an epoch",
        )
    if cert_habitat is None:
        return CertVerificationResult(
            ok=False, code="REJECT_CERT_REQUIRED",
            reason="certificate does not carry a habitat digest",
        )

    # Epoch check: cert must cover the current epoch.
    # Both directions: epoch < cert_epoch means the cert is not yet valid
    # (issued for a future epoch), epoch > cert_epoch_end means expired.
    if isinstance(cert_epoch, (int, float)):
        if epoch < cert_epoch:
            return CertVerificationResult(
                ok=False, code="REJECT_EPOCH_NOT_YET_VALID",
                reason=f"epoch {epoch} precedes cert start {cert_epoch}",
            )
    cert_epoch_end = getattr(cert, "cert_epoch_end", cert_epoch)
    if isinstance(cert_epoch_end, (int, float)):
        # Simple interval: epoch_end is the last valid epoch (inclusive)
        if epoch > cert_epoch_end:
            return CertVerificationResult(
                ok=False, code="REJECT_EPOCH_EXPIRED",
                reason=f"certificate expired at epoch {cert_epoch_end}, "
                       f"current epoch is {epoch}",
            )

    # Habitat check: must match the profile's habitat
    expected_habitat = getattr(profile, "habitat", None)
    if expected_habitat is not None:
        # Normalise to bytes for comparison
        if isinstance(cert_habitat, str):
            cert_habitat = bytes.fromhex(cert_habitat)
        if cert_habitat != expected_habitat:
            return CertVerificationResult(
                ok=False, code="REJECT_HABITAT_MISMATCH",
                reason="certificate habitat does not match WAF profile habitat",
            )

    return CertVerificationResult(ok=True, code="", reason="")


class PQCActorRiskTracker(ActorRiskTracker):
    """Behavioural risk tracker that requires a valid certificate for
    scoring rejected requests.

    Anonymous callers (no cert, or cert fails verification) are rejected
    with ``REJECT_AUTH_BYPASS`` — they are never silently scored.  This
    prevents an attacker from probing the risk system without identity.
    """

    def __init__(
        self,
        profile: Any,
        *,
        epoch_source: Optional[Callable[[], int]] = None,
        cert_verifier: Optional[Callable[..., CertVerificationResult]] = None,
        **tracker_kwargs: Any,
    ) -> None:
        super().__init__(**tracker_kwargs)
        self._profile = profile
        self._epoch_source = epoch_source or (lambda: 0)
        self._cert_verifier = cert_verifier or verify_caller_cert

    def observe_rejected(
        self,
        *,
        actor: str,
        method: str,
        cert: Any = None,
        code: str = "REJECT_BEHAVIOURAL",
        now: float | None = None,
    ) -> tuple[str, str] | None:
        """Score a rejected request, requiring a valid certificate.

        Returns:
            (reject_code, reason) — either the cert rejection code or the
            behavioural risk decision from the parent tracker.

        Raises:
            Nothing — all failures are returned as (code, reason) tuples.
        """
        # Cert-required guard: no cert -> reject, never score
        if cert is None:
            return ("REJECT_AUTH_BYPASS",
                    "rejected request requires a valid caller certificate; "
                    "anonymous callers are not scored")

        epoch = self._epoch_source()
        habitat = getattr(self._profile, "habitat", b"\x00" * 32)

        cert_result = self._cert_verifier(
            cert, profile=self._profile, epoch=epoch, habitat=habitat,
        )

        if not cert_result.ok:
            return (cert_result.code, cert_result.reason)

        # Cert valid: delegate to the parent's scoring logic
        return self.observe(actor, method, rejected=True, code=code, now=now)

    def observe_allowed(
        self,
        *,
        actor: str,
        method: str,
        code: str | None = None,
        now: float | None = None,
    ) -> tuple[str, str] | None:
        """Score an allowed request (cert optional for allowed calls).

        Allowed callers are scored but not cert-gated — the gate already
        decided to allow, so the risk tracker only refines the score.
        """
        return self.observe(actor, method, rejected=False, code=code, now=now)
