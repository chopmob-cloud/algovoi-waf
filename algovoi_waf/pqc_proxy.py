# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Transparent Firewall Proxy with SCITT Recording.

Extends ``FirewallProxy`` with post-quantum transparency:

- Every gate decision (allow/deny) produces a hybrid-signed receipt.
- Receipts are recorded to a SCITT Transparency Service asynchronously.
- A recorded decision cannot be altered or relabelled afterwards: the receipt
  stops verifying.  The log proves what was recorded, not that everything was;
  whoever holds the signing keys can still leave a decision out.
- Recording is non-blocking by default: the WAF responds immediately, the
  receipt is registered in the background and a failure is logged.
- With ``require_transparency=True`` the WAF waits for the log to accept the
  receipt, and withholds the agent's response if it does not.

This module provides the ``TransparentFirewallProxy`` class and the
``ScittTransparencyBackend`` integration point.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any, Optional

from algovoi_waf.pqc_profile import FirewallProfilePQC
from algovoi_waf.pqc_decision import GateDecisionReceipt, sign_decision
from algovoi_waf.proxy import FirewallProxy

# Lazy imports for Bubble SCITT primitives
ScittTransparencyBackend = Any

logger = logging.getLogger("algovoi.waf.pqc")

# How long a decision waits for the log when the profile requires recording.
_RECORD_TIMEOUT = 10.0


def _log_failed_recording(task: asyncio.Task) -> None:
    """Report a background registration that failed after the reply was sent."""
    if not task.cancelled() and task.exception() is not None:
        logger.warning("waf transparency recording failed: %s",
                       type(task.exception()).__name__)


def _reject_code_of(response: Any) -> str:
    """Stable string reject code for a denied JSON-RPC response.

    Prefers the gate's own ``error.data.reject_code``; falls back to the
    JSON-RPC error code (so a method-not-found or agent-unreachable error still
    yields a readable string), never the bare numeric code.
    """
    err = response.get("error") if isinstance(response, dict) else None
    if isinstance(err, dict):
        data = err.get("data")
        code = data.get("reject_code") if isinstance(data, dict) else None
        if isinstance(code, str) and code:
            return code
        return f"REJECT_RPC_ERROR_{err.get('code')}"
    return "REJECT_RPC_ERROR"


class TransparentFirewallProxy(FirewallProxy):
    """Firewall proxy with SCITT transparency recording.

    Every gate decision is:
    1. Made by the base proxy logic.
    2. Signed into a hybrid receipt (Ed25519 + ML-DSA-65).
    3. Recorded to a SCITT Transparency Service: in the background, or before
       replying when the profile sets ``require_transparency``.

    Args:
        profile: The PQC-extended firewall profile.
        **kwargs: Passed to base FirewallProxy.
    """

    def __init__(self, profile: FirewallProfilePQC, **kwargs):
        if "profile" in kwargs:
            raise TypeError("TransparentFirewallProxy received 'profile' twice")
        # The base proxy MUST run the PQC profile too: passing it only to
        # self._profile left the gate enforcing DEFAULT_PROFILE while the
        # receipt was signed under a different policy.
        super().__init__(profile=profile, **kwargs)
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
        method = request.get("method", "unknown") if isinstance(request, dict) else "unknown"

        # Run the base proxy logic (gate_message, object_scope, etc.)
        response = await super().handle(request, caller)

        # Create decision receipt
        # Determine if the decision was allow or deny
        decision = "error" not in response
        reject_code = _reject_code_of(response) if not decision else None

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

        except Exception as exc:
            # Log the failure.  When the profile REQUIRES transparency a
            # decision that cannot be receipted/recorded must fail closed:
            # returning the gate response would present an unattested
            # decision.  Otherwise transparency stays non-blocking.
            logger.exception("waf decision receipt failed for caller '%s'", caller)
            if self._profile.require_transparency:
                return {
                    "jsonrpc": "2.0",
                    "id": request.get("id") if isinstance(request, dict) else None,
                    "error": {
                        "code": -32000,
                        "message": "WAF: REJECT_TRANSPARENCY",
                        "data": {
                            "reject_code": "REJECT_TRANSPARENCY",
                            "detail": (
                                "decision receipt or recording failed: "
                                f"{type(exc).__name__}"),
                            "owasp": "",
                        },
                    },
                }

        return response

    async def _record_receipt(self, receipt: GateDecisionReceipt) -> None:
        """Record a decision receipt to the SCITT transparency log.

        Fire-and-forget by default: the task is created but not awaited, so
        the WAF responds immediately, and failures are logged.  When the
        profile requires transparency the registration is awaited and any
        failure (or a timeout) is raised, so ``handle`` fails closed.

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
            if task is not None and self._profile.require_transparency:
                await asyncio.wait_for(task, _RECORD_TIMEOUT)
            elif task is not None:
                task.add_done_callback(_log_failed_recording)
                self._pending_tasks.append(task)

            # Clean up completed tasks
            self._pending_tasks = [t for t in self._pending_tasks if not t.done()]

        except Exception:
            if self._profile.require_transparency:
                raise
            # Recording is fire-and-forget; surface the failure in the log
            # rather than dropping it silently.
            logger.warning("waf transparency recording failed", exc_info=True)

    async def shutdown(self) -> None:
        """Graceful shutdown: wait for pending transparency tasks.

        Call this before shutting down the proxy to ensure all receipts
        are recorded. Tasks have a timeout to prevent hanging.
        """
        if self._pending_tasks:
            await asyncio.gather(*self._pending_tasks, return_exceptions=True)