# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi-WAF — Transparent Firewall Proxy with Decision Receipts.

Wraps the classical :class:`~algovoi_waf.proxy.FirewallProxy` so that every
gate decision (allow or deny) produces a hybrid-signed
:class:`~algovoi_waf.pqc_decision.GateDecisionReceipt` and, when the profile
requires transparency, records it to an optional SCITT-backed backend.

The proxy is transport-agnostic: it accepts the same ``(caller, method,
message)`` triple as the gate and returns the gate's response dict augmented
with a ``receipt`` key (the encoded receipt) when transparency is enabled.

Mutation guard:
- Transparency guard: disable receipt generation -> decisions are no longer
  auditable, breaking the transparency property.  The mutation check proves
  this is caught.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional

from algovoi_waf.gate import DEFAULT_PROFILE
from algovoi_waf.pqc_decision import GateDecisionReceipt, issue_receipt
from algovoi_waf.proxy import FirewallProxy


class TransparentFirewallProxy(FirewallProxy):
    """FirewallProxy that emits a signed receipt for every gate decision.

    Args:
        agent_url: The upstream A2A agent URL.
        profile: FirewallProfilePQC instance (default: DEFAULT_PROFILE).
        epoch_source: Callable returning the current epoch (default: 0).
        habitat: 32-byte chain habitat digest (default: 32 zero bytes).
        classical_key: Ed25519 private key for receipt signing.
        pqc_key: ML-DSA-65 private key for receipt signing.
        transparency_backend: Optional async callable that receives each
            encoded receipt for SCITT registration.  When None, receipts
            are still produced but not recorded externally.
        **proxy_kwargs: Passed through to :class:`FirewallProxy`.
    """

    def __init__(
        self,
        agent_url: str,
        profile: Any = None,
        *,
        epoch_source: Optional[Callable[[], int]] = None,
        habitat: bytes = b"\x00" * 32,
        classical_key: Any = None,
        pqc_key: Any = None,
        transparency_backend: Optional[Callable[[bytes], Any]] = None,
        **proxy_kwargs: Any,
    ) -> None:
        super().__init__(agent_url, profile if profile is not None else DEFAULT_PROFILE,
                         **proxy_kwargs)
        self._profile = profile
        self._epoch_source = epoch_source or (lambda: 0)
        self._habitat = habitat
        self._classical_key = classical_key
        self._pqc_key = pqc_key
        self._transparency_backend = transparency_backend
        self._receipts: list[GateDecisionReceipt] = []

    @property
    def receipts(self) -> list[GateDecisionReceipt]:
        """All receipts produced so far (in-memory, for testing/audit)."""
        return list(self._receipts)

    async def handle(self, request: dict[str, Any], caller: str) -> dict[str, Any]:
        """Gate a request and produce a signed receipt for the decision.

        Returns the gate's normal response dict, augmented with a ``receipt``
        key containing the encoded GateDecisionReceipt when signing keys are
        configured.  When ``transparency_backend`` is set, the receipt is
        also sent to it asynchronously (best-effort, non-blocking).
        """
        method = request.get("method", "")

        # Delegate to the parent gate logic
        response = await super().handle(request, caller)

        # Determine the decision from the response shape
        is_error = "error" in response
        reject_code = None
        if is_error:
            err = response["error"]
            if isinstance(err, dict):
                # The real WAF code lives in error.data.reject_code;
                # error.code is the generic JSON-RPC -32000/-32601 and
                # must never end up in an audited receipt.
                data = err.get("data")
                if isinstance(data, dict) and isinstance(data.get("reject_code"), str):
                    reject_code = data["reject_code"]
                else:
                    reject_code = "REJECT_UNKNOWN"
            else:
                reject_code = str(err)

        # Produce a receipt when signing keys are available
        receipt_bytes = None
        if self._classical_key is not None and self._pqc_key is not None:
            receipt = issue_receipt(
                decision=not is_error,
                reject_code=reject_code,
                profile=self._profile,
                caller=caller,
                method=method,
                message=request,
                epoch=self._epoch_source(),
                habitat=self._habitat,
                classical_key=self._classical_key,
                pqc_key=self._pqc_key,
            )
            self._receipts.append(receipt)
            receipt_bytes = receipt.encode()

            # Best-effort transparency recording (non-blocking)
            if self._transparency_backend is not None:
                try:
                    result = self._transparency_backend(receipt_bytes)
                    if asyncio.iscoroutine(result):
                        asyncio.ensure_future(result)
                except Exception:
                    pass  # transparency is best-effort, never blocks a decision

            # Augment the response with the receipt
            response = dict(response)
            response["receipt"] = receipt_bytes

        return response
