"""Zero-dependency ASGI app: a runnable, discoverable WAF front door.

Routes:
    GET  /.well-known/agent-card.json  -> the A2A AgentCard (discovery)
    GET  /healthz                      -> liveness
    POST /                             -> gate an A2A JSON-RPC message, then
                                          forward to the protected agent

Caller identity comes from the ``X-Authenticated-Caller`` header, set by an
upstream auth proxy — the WAF consumes identity, it does not authenticate.

Run it (any ASGI server), e.g.::

    AGENT_URL=https://agent.internal uvicorn algovoi_waf.serve:app

``app`` is built from ``AGENT_URL`` in the environment.  Build your own with
``make_app(agent_url, profile=...)`` to inject a profile or a test forwarder.
"""

from __future__ import annotations

import json
import os
from typing import Any, Awaitable, Callable

from algovoi_waf.discovery import build_agent_card
from algovoi_waf.gate import DEFAULT_PROFILE, FirewallProfile
from algovoi_waf.proxy import FirewallProxy

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


class WAFApp:
    """ASGI application wrapping a :class:`FirewallProxy`."""

    def __init__(self, proxy: FirewallProxy,
                 profile: FirewallProfile = DEFAULT_PROFILE) -> None:
        self.proxy = proxy
        self._card = build_agent_card(profile)
        # Coarse pre-parse DoS guard: the raw request body must not exceed the
        # profile's task-size limit. The precise JCS-size cap still runs in the
        # gate after parsing; this stops a memory bomb before json.loads.
        self._max_body = profile.max_task_message_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        method = scope.get("method", "GET")
        path = scope.get("path", "/")

        if method == "GET" and path == "/.well-known/agent-card.json":
            await self._json(send, 200, self._card)
            return
        if method == "GET" and path == "/healthz":
            await self._json(send, 200, {"status": "ok"})
            return
        if method == "POST" and path == "/":
            await self._handle_rpc(scope, receive, send)
            return

        await self._json(send, 404, {"error": "not found"})

    async def _handle_rpc(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Reject an over-declared Content-Length before reading a single byte.
        clen = _header(scope, b"content-length")
        if clen and clen.isdigit() and int(clen) > self._max_body:
            await self._json(send, 413, _too_large(self._max_body))
            return
        body = await self._read_body(receive, self._max_body)
        if body is None:                       # streamed past the cap
            await self._json(send, 413, _too_large(self._max_body))
            return
        try:
            request = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            # Malformed JSON never reaches the agent — a WAF must fail closed.
            await self._json(send, 400, _parse_error())
            return
        if not isinstance(request, dict):
            await self._json(send, 400, _parse_error())
            return

        caller = _header(scope, b"x-authenticated-caller") or "anonymous"
        response = await self.proxy.handle(request, caller)
        await self._json(send, 200, response)

    @staticmethod
    async def _read_body(receive: Receive, max_bytes: int) -> bytes | None:
        """Read the request body, aborting to None once it exceeds *max_bytes*.

        Bounds accumulation so an unbounded (or chunked, Content-Length-less)
        body cannot exhaust memory before the message is even parsed.
        """
        chunks: list[bytes] = []
        total = 0
        while True:
            event = await receive()
            if event["type"] == "http.request":
                part = event.get("body", b"") or b""
                total += len(part)
                if total > max_bytes:
                    return None
                chunks.append(part)
                if not event.get("more_body", False):
                    break
            elif event["type"] == "http.disconnect":
                break
        return b"".join(chunks)

    @staticmethod
    async def _json(send: Send, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(raw)).encode("ascii")),
                (b"x-content-type-options", b"nosniff"),
                (b"x-frame-options", b"DENY"),
                (b"referrer-policy", b"no-referrer"),
            ],
        })
        await send({"type": "http.response.body", "body": raw})


def _header(scope: Scope, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k.lower() == name:
            try:
                return v.decode("utf-8")
            except UnicodeDecodeError:
                return v.decode("latin-1", errors="replace")
    return None


def _parse_error() -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": None,
            "error": {"code": -32700, "message": "Parse error"}}


def _too_large(limit: int) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": None,
            "error": {"code": -32000, "message": "WAF: REJECT_OVER_TASK_SIZE",
                      "data": {"reject_code": "REJECT_OVER_TASK_SIZE",
                               "detail": f"request body exceeds {limit} bytes",
                               "owasp": "API4:2023 Unrestricted Resource Consumption"}}}


def make_app(agent_url: str, profile: FirewallProfile = DEFAULT_PROFILE,
             **proxy_kwargs: Any) -> WAFApp:
    """Build a :class:`WAFApp` for *agent_url* with *profile*."""
    proxy = FirewallProxy(agent_url, profile=profile, **proxy_kwargs)
    return WAFApp(proxy, profile)


# Module-level app for `uvicorn algovoi_waf.serve:app`.
app = make_app(os.environ.get("AGENT_URL", "http://localhost:9999"))
