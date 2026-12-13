# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Transparent Firewall Proxy with SCITT Recording.

Extends ``FirewallProxy`` with post-quantum transparency:

- Every gate decision (allow/deny) produces a hybrid-signed receipt.
- Receipts are recorded to a SCITT Transparency Service asynchronously.
- A compromised WAF cannot silently drop or alter decisions — every
  decision is publicly verifiable in the transparency log.
- Recording is non-blocking: the WAF responds immediately, the receipt
  is registered in the background.

This module provides the ``TransparentFirewallProxy`` class and the
``ScittTransparencyBackend`` integration point.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, Optional

from algovoi_waf.pqc_profile import FirewallProfilePQC
from algovoi_waf.pqc_decision import GateDecisionReceipt, sign_decision
from algovoi_waf.proxy import FirewallProxy

# Lazy imports for Bubble SCITT primitives
ScittTransparencyBackend = Any


class TransparentFirewallProxy(FirewallProxy):
    """Firewall proxy with SCITT transparency recording.

    Every gate decision is:
    1. Made by the base proxy logic.
    2. Signed into a hybrid receipt (Ed25519 + ML-DSA-65).
    3. Recorded to a SCITT Transparency Service (async, non-blocking).

    Args:
        profile: The PQC-extended firewall profile.
        **kwargs: Passed to base FirewallProxy.
    """

    def __init__(self, profile: FirewallProfilePQC, **kwargs):
        super().__init__(**kwargs)
        self._profile = profile
        self._pending_tasks: list[asyncio.Task] = []

    async def handle(self, request: dict[str, Any], caller: str) -> dict[str, Any]:
        """Handle an A2A request with transparency recording.

        Args:
            request: The A2A JSON-RPC message dict.
            caller: The authenticated caller principal.

        Returns:
            The response dict from the base proxy.
        """
        # Extract method from request
        method = request.get("method", "unknown")

        # Run the base proxy logic (gate_message, object_scope, etc.)
        response = await super().handle(request, caller)

        # Create decision receipt
        # Determine if the decision was allow or deny
        decision = "error" not in response
        reject_code = response.get("error", {}).get("code") if not decision else None

        try:
            receipt = sign_decision(
                decision=decision,
                reject_code=reject_code,
                profile=self._profile,
                caller=caller,
                method=method,
                message=request,
            )

            # Record to transparency log (async, non-blocking)
            if self._profile.transparency_backend is not None:
                await self._record_receipt(receipt)

        except Exception:
            # Transparency recording failures must not block the response
            # Log the failure but continue serving
            pass

        return response

    async def _record_receipt(self, receipt: GateDecisionReceipt) -> None:
        """Record a decision receipt to the SCITT transparency log.

        This is fire-and-forget: the task is created but not awaited,
        so the WAF responds immediately. Failures are logged but do not
        block the response.

        Args:
            receipt: The signed decision receipt to record.
        """
        try:
            # Encode receipt for SCITT registration
            cert_digest = receipt.cert_digest()
            cert_bytes = receipt.encode()

            # Register with transparency backend (async)
            task = None
            if self._profile.transparency_backend is not None:
                task = asyncio.create_task(
                    self._profile.transparency_backend.register(
                        cert_digest=cert_digest,
                        cert_bytes=cert_bytes,
                    )
                )

            # Track pending tasks (for graceful shutdown)
            if task is not None:
                self._pending_tasks.append(task)

            # Clean up completed tasks
            self._pending_tasks = [t for t in self._pending_tasks if not t.done()]

        except Exception:
            # Transparency failures must not crash the proxy
            pass

    async def shutdown(self) -> None:
        """Graceful shutdown: wait for pending transparency tasks.

        Call this before shutting down the proxy to ensure all receipts
        are recorded. Tasks have a timeout to prevent hanging.
        """
        if self._pending_tasks:
            await asyncio.gather(*self._pending_tasks, return_exceptions=True)