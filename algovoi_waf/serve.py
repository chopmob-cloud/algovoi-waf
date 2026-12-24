"""Zero-dependency ASGI app: a runnable, discoverable WAF front door.

Routes:
    GET  /.well-known/agent-card.json  -> the A2A AgentCard (discovery)
    GET  /healthz                      -> liveness
    POST /                             -> gate an A2A JSON-RPC message, then
                                          forward to the protected agent

Caller identity comes from the ``X-Authenticated-Caller`` header, set by an
upstream auth proxy — the WAF consumes identity, it does not authenticate.
To bind the app to that proxy, configure a shared secret (``proxy_secret=`` on
``make_app``/``WAFApp``, or ``ALGOVOI_WAF_PROXY_SECRET`` for the module-level
``app``): every POST must then also carry ``X-Proxy-Secret`` equal to it
(constant-time compare) and is refused 403 without it.  Without a configured
secret the header is trusted as before (documented deployment contract).

Run it (any ASGI server), e.g.::

    AGENT_URL=https://agent.internal uvicorn algovoi_waf.serve:app

``app`` is built from ``AGENT_URL`` in the environment.  Build your own with
``make_app(agent_url, profile=...)`` to inject a profile or a test forwarder.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from typing import Any, Awaitable, Callable

from algovoi_waf.discovery import build_agent_card
from algovoi_waf.gate import DEFAULT_PROFILE, FirewallProfile
from algovoi_waf.proxy import FirewallProxy

logger = logging.getLogger("algovoi.waf.serve")

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


class WAFApp:
    """ASGI application wrapping a :class:`FirewallProxy`."""

    def __init__(self, proxy: FirewallProxy,
                 profile: FirewallProfile = DEFAULT_PROFILE,
                 proxy_secret: str | None = None) -> None:
        self.proxy = proxy
        self._card = build_agent_card(profile)
        # Optional shared secret binding this app to its upstream auth proxy:
        # when set, every POST must present X-Proxy-Secret matching it.
        self._proxy_secret = proxy_secret if proxy_secret else None
        # Coarse pre-parse DoS guard: the raw request body must not exceed the
        # profile's task-size limit. The precise JCS-size cap still runs in the
        # gate after parsing; this stops a memory bomb before json.loads.
        self._max_body = profile.max_task_message_size

    def _proxy_authorised(self, scope: Scope) -> bool:
        """Constant-time check of X-Proxy-Secret when a secret is configured."""
        if self._proxy_secret is None:
            return True
        presented = _header(scope, b"x-proxy-secret") or ""
        return hmac.compare_digest(presented.encode("utf-8", "replace"),
                                   self._proxy_secret.encode("utf-8"))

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
        if not self._proxy_authorised(scope):
            await self._json(send, 403, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "proxy secret missing or invalid"}})
            return
        # Reject an over-declared Content-Length before reading a single byte.
        # Only a short ASCII decimal header is a length: "²" or a 5000-digit
        # string is a malformed header (400), never ValueError/500.
        clen = _header(scope, b"content-length")
        if clen is not None:
            if not (clen.isascii() and clen.isdigit() and len(clen) <= 20):
                await self._json(send, 400, _parse_error())
                return
            if int(clen) > self._max_body:
                await self._json(send, 413, _too_large(self._max_body))
                return
        body = await self._read_body(receive, self._max_body)
        if body is None:                       # streamed past the cap
            await self._json(send, 413, _too_large(self._max_body))
            return
        try:
            request = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            # Malformed JSON never reaches the agent — a WAF must fail closed.
            await self._json(send, 400, _parse_error())
            return
        if not isinstance(request, dict):
            await self._json(send, 400, _parse_error())
            return

        # Two identities means the client sent its own and the auth proxy added
        # another instead of replacing it.  Either choice could be the forged one.
        if sum(1 for k, _ in scope.get("headers", [])
               if k.lower() == b"x-authenticated-caller") > 1:
            await self._json(send, 400, {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "ambiguous caller identity"}})
            return
        caller = _header(scope, b"x-authenticated-caller") or "anonymous"
        try:
            response = await self.proxy.handle(request, caller)
        except Exception:  # noqa: BLE001 - never leak a traceback, fail closed
            logger.exception("waf proxy raised; answering internal error")
            await self._json(send, 500, {
                "jsonrpc": "2.0", "id": request.get("id"),
                "error": {"code": -32603, "message": "Internal error"}})
            return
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
             proxy_secret: str | None = None,
             **proxy_kwargs: Any) -> WAFApp:
    """Build a :class:`WAFApp` for *agent_url* with *profile*."""
    proxy = FirewallProxy(agent_url, profile=profile, **proxy_kwargs)
    return WAFApp(proxy, profile, proxy_secret=proxy_secret)


# Module-level app for `uvicorn algovoi_waf.serve:app`.
app = make_app(os.environ.get("AGENT_URL", "http://localhost:9999"),
               proxy_secret=os.environ.get("ALGOVOI_WAF_PROXY_SECRET") or None)
