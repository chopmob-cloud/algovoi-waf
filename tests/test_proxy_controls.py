"""Proxy / ASGI integration: controls that were only tested at gate level.

Drives the real WAFApp (and FirewallProxy) so SSRF, payment binding, oversize,
rate, and the ASGI body cap are exercised end-to-end, not just in gate_message.

    python tests/test_proxy_controls.py
"""

import asyncio
import json
import os
import sys
import time
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from algovoi_waf.behaviour import ActorRiskTracker, BehaviourPolicy
from algovoi_waf.gate import FirewallProfile
from algovoi_waf.rate_limiter import RateLimiter
from algovoi_waf.serve import make_app


def _app(profile=None, **kw):
    kw.setdefault("resolve_hosts", False)   # SSRF resolution has its own test
    # These cases model a client that assigns its own task id, so they run in
    # adopt mode; the default (deny) is exercised in tests/test_object_scope.py.
    base = replace(profile or FirewallProfile(), object_scope_unknown_ids="adopt")
    app = make_app("http://agent.internal", profile=base, **kw)
    app.proxy._forward_sync = lambda target, raw: {
        "jsonrpc": "2.0", "id": json.loads(raw).get("id"), "result": {"ok": True}}
    return app


async def _call(app, body, headers=None):
    scope = {"type": "http", "method": "POST", "path": "/", "headers": headers or []}
    sent = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(ev):
        sent.append(ev)

    await app(scope, receive, send)
    return sent[0]["status"], json.loads(sent[1]["body"].decode())


def _send(text="hello", **extra):
    task = {"id": "t1", "message": {"parts": [{"type": "text", "text": text}]}}
    task.update(extra)
    return {"jsonrpc": "2.0", "method": "tasks/send", "id": "1",
            "params": {"task": task}}


def _code(payload):
    return payload.get("error", {}).get("data", {}).get("reject_code")


async def _run() -> None:
    # SSRF through the proxy
    app = _app()
    st, p = await _call(app, json.dumps(_send("fetch http://169.254.169.254/latest")).encode())
    assert st == 200 and _code(p) == "REJECT_SSRF_URL", p

    # Payment binding through the proxy (require_payment_reference profile)
    app = _app(FirewallProfile(require_payment_reference=True))
    st, p = await _call(app, json.dumps(_send("buy widget")).encode())
    assert st == 200 and _code(p) == "REJECT_UNVERIFIED_PAYMENT", p

    # Oversize prompt through the proxy
    app = _app(FirewallProfile(max_prompt_length=20))
    st, p = await _call(app, json.dumps(_send("x" * 100)).encode())
    assert st == 200 and _code(p) == "REJECT_PROMPT_OVER_SIZE", p

    # ASGI body cap: raw body larger than the profile limit is 413'd pre-parse
    app = _app(FirewallProfile(max_task_message_size=500))
    big = json.dumps(_send("A" * 2000)).encode()
    assert len(big) > 500
    st, p = await _call(app, big)
    assert st == 413 and _code(p) == "REJECT_OVER_TASK_SIZE", (st, p)
    # ...and an over-declared Content-Length is refused before any read
    st, p = await _call(app, b"{}", headers=[(b"content-length", b"999999")])
    assert st == 413 and _code(p) == "REJECT_OVER_TASK_SIZE", (st, p)

    # Payment-caller binding: a ref authorized for bob cannot be used by alice.
    # Ref must be otherwise valid (fresh issuedAt) so the gate passes and the
    # proxy-level caller-binding is what does the rejecting.
    app = _app()
    req = _send("buy")
    req["params"]["task"]["metadata"] = {"x402PaymentRef": {
        "scheme": "exact", "network": "algorand-mainnet", "maxAmountRequired": "100",
        "payTo": "M", "asset": "0", "issuedAt": int(time.time()), "payer": "bob"}}
    assert _code(await app.proxy.handle(req, "alice")) == "REJECT_PAYMENT_MISMATCH"
    assert "result" in await app.proxy.handle(req, "bob")   # rightful payer ok

    # Rate-limit exhaustion through the proxy (1 token, no refill)
    app = _app(rate_limiter=RateLimiter(max_tokens=1, refill_rate=0.0))
    st, p = await _call(app, json.dumps(_send("one")).encode())
    assert st == 200 and "result" in p, p           # first admitted
    st, p = await _call(app, json.dumps(_send("two")).encode())
    assert st == 200 and _code(p) == "REJECT_OVER_RATE", p   # second refused

    # ARTEX-class first wave: a SQL-injection payload in a task part is refused
    # end to end, with the payload class named in the response.
    app = _app()
    st, p = await _call(app, json.dumps(
        _send("1 UNION SELECT password FROM users")).encode())
    assert st == 200 and _code(p) == "REJECT_SQLI", p

    # ...and a caller sweeping unknown methods escalates from per-request
    # refusal to a scan block, without touching another caller.
    app = _app(behaviour=ActorRiskTracker(
        BehaviourPolicy(enumeration_threshold=3, burst_threshold=10 ** 6,
                        min_events=10 ** 6)))
    codes = []
    for i in range(5):
        req = {"jsonrpc": "2.0", "method": f"tasks/probe{i}", "id": str(i)}
        st, p = await _call(app, json.dumps(req).encode(),
                            headers=[(b"x-authenticated-caller", b"scanner")])
        codes.append(_code(p))
    assert codes[:3] == ["REJECT_UNKNOWN_METHOD"] * 3, codes
    assert codes[3] == "REJECT_SCAN_DETECTED", codes
    st, p = await _call(app, json.dumps(_send("hello")).encode(),
                        headers=[(b"x-authenticated-caller", b"customer")])
    assert st == 200 and "result" in p, p

    # ── Fail-closed proxy/serve layer (review 2026-12-14) ──────────────
    import http.server
    import threading
    import unittest.mock as _mock
    import urllib.error as _urlerror

    import algovoi_waf.proxy as _proxymod
    from algovoi_waf.gate import FirewallError, gate_message
    from algovoi_waf.proxy import FirewallProxy

    # Upstream-proxy binding: with a secret configured, a POST without the
    # right X-Proxy-Secret is 403 and nothing is forwarded.
    app = _app(proxy_secret="s3cret")
    st, p = await _call(app, json.dumps(_send("hello")).encode())
    assert st == 403 and p["error"]["code"] == -32001, (st, p)
    st, p = await _call(app, json.dumps(_send("hello")).encode(),
                        headers=[(b"x-proxy-secret", b"wrong")])
    assert st == 403, (st, p)
    st, p = await _call(app, json.dumps(_send("hello")).encode(),
                        headers=[(b"x-proxy-secret", b"s3cret")])
    assert st == 200 and "result" in p, (st, p)

    # Malformed Content-Length is a 400, never a ValueError/500; a JSON array
    # body is not a JSON-RPC request.
    app = _app()
    st, p = await _call(app, b"{}", headers=[(b"content-length", "²".encode())])
    assert st == 400 and p["error"]["code"] == -32700, (st, p)
    st, p = await _call(app, b"{}", headers=[(b"content-length", b"9" * 21)])
    assert st == 400, (st, p)
    st, p = await _call(app, b"[]")
    assert st == 400, (st, p)

    # A non-dict request and a gate crash fail closed as REJECT_SCHEMA; a
    # crashed DNS screen fails closed as an SSRF refusal.
    assert _code(await app.proxy.handle(["not", "an", "object"], "alice")) == "REJECT_SCHEMA"
    with _mock.patch("algovoi_waf.proxy.gate_message",
                     side_effect=RuntimeError("boom")):
        assert _code(await app.proxy.handle(_send("hello"), "alice")) == "REJECT_SCHEMA"
    app_dns = _app(resolve_hosts=True)
    with _mock.patch("algovoi_waf.proxy.screen_message",
                     side_effect=RuntimeError("resolver down")):
        assert _code(await app_dns.proxy.handle(_send("hello"), "alice")) == "REJECT_SSRF_URL"
    assert FirewallProxy._extract_task_id_from_response({}, ["id"]) is None

    # Payment binding: a reference with no demand, and duplicate references,
    # are both refused by the gate.
    ref = {"scheme": "exact", "network": "algorand", "maxAmountRequired": "1000",
           "payTo": "M", "asset": "ASA", "issuedAt": int(time.time())}
    prof = FirewallProfile(require_payment_reference=True)
    msg = _send("buy")
    msg["params"]["task"]["metadata"] = {"x402PaymentRef": dict(ref)}
    try:
        gate_message(msg, prof, now=time.time())
        raise AssertionError("reference without a demand was accepted")
    except FirewallError as exc:
        assert exc.code == "REJECT_UNVERIFIED_PAYMENT", exc.code
    dup = _send("buy")
    dup["params"]["task"]["metadata"] = {"a": dict(ref), "b": dict(ref)}
    try:
        gate_message(dup, prof, now=time.time())
        raise AssertionError("duplicate references were accepted")
    except FirewallError as exc:
        assert exc.code == "REJECT_UNVERIFIED_PAYMENT", exc.code
    # A present but malformed reference is refused even without require, on
    # the shipped default profile (Mistral validation 2026-12-14).
    junk = _send("buy")
    junk["params"]["task"]["metadata"] = {"x402PaymentRef": "junk"}
    try:
        gate_message(junk, FirewallProfile(), now=time.time())
        raise AssertionError("a malformed payment reference was accepted")
    except FirewallError as exc:
        assert exc.code == "REJECT_UNVERIFIED_PAYMENT", exc.code

    # Forwarder: a redirect is refused, a non-object body is refused, and the
    # response read is capped.
    class _Agent(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/ok")
                self.end_headers()
                return
            body = (b'[1,2,3]' if self.path == "/list"
                    else b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}')
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.HTTPServer(("127.0.0.1", 0), _Agent)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        assert FirewallProxy._forward_sync(base + "/", b"{}")["result"]["ok"] is True
        try:
            FirewallProxy._forward_sync(base + "/redirect", b"{}")
            raise AssertionError("a redirect was followed")
        except _urlerror.HTTPError as exc:
            assert "redirect refused" in str(exc)
        try:
            FirewallProxy._forward_sync(base + "/list", b"{}")
            raise AssertionError("a non-object body was accepted")
        except ValueError as exc:
            assert "not a JSON object" in str(exc)
        old_cap = _proxymod._MAX_AGENT_RESPONSE_BYTES
        _proxymod._MAX_AGENT_RESPONSE_BYTES = 5
        try:
            try:
                FirewallProxy._forward_sync(base + "/", b"{}")
                raise AssertionError("an oversize response was accepted")
            except ValueError as exc:
                assert "exceeds" in str(exc)
        finally:
            _proxymod._MAX_AGENT_RESPONSE_BYTES = old_cap
    finally:
        srv.shutdown()
        srv.server_close()


def test_proxy_controls() -> None:
    asyncio.run(_run())


def test_response_id_claim_or_mask() -> None:
    """Agent-named response id: claimed when unowned, masked when owned by another."""
    async def run() -> None:
        app = _app()
        # bob creates and owns task-shared through the proxy
        st, p = await _call(app, json.dumps(_send("hello", id="task-shared")).encode(),
                            headers=[(b"x-authenticated-caller", b"bob")])
        assert st == 200 and "result" in p, p
        # A hostile/buggy agent answers alice naming bob's task id, with a body.
        app.proxy._forward_sync = lambda target, raw: {
            "jsonrpc": "2.0", "id": json.loads(raw).get("id"),
            "result": {"id": "task-shared", "secret": "owned-by-bob"}}
        req = _send("hello", id="task-alice")
        resp = await app.proxy.handle(req, "alice")
        assert resp.get("error", {}).get("code") == -32601, resp
        assert "secret" not in json.dumps(resp), resp
        # The collision did not transfer or drop bob's ownership.
        assert "result" in await app.proxy.handle(_send("hi", id="task-shared"), "bob")
        # An unowned response id is claimed for the caller.
        app.proxy._forward_sync = lambda target, raw: {
            "jsonrpc": "2.0", "id": json.loads(raw).get("id"),
            "result": {"id": "task-fresh"}}
        resp = await app.proxy.handle(_send("hello", id="task-alice2"), "alice")
        assert resp.get("result", {}).get("id") == "task-fresh", resp
        assert app.proxy.tasks.check("task-fresh", "alice") is True

    asyncio.run(run())


def test_owner_only_ttl_refresh() -> None:
    """A non-owner cannot claim or refresh; the owner re-claiming extends TTL."""
    from algovoi_waf.tenancy import TaskStore

    s = TaskStore()
    assert s.claim("task-x", "alice", ttl=60) is True
    assert s.claim("task-x", "bob", ttl=60) is False        # never steals or refreshes
    assert s.check("task-x", "alice") is True
    assert s.check("task-x", "bob") is False
    # Owner refresh: a 0.4 s entry re-claimed at 0.2 s with a 5 s TTL is still
    # owned past the original 0.4 s deadline (generous margins for loaded CI).
    assert s.claim("task-y", "alice", ttl=0.4) is True
    time.sleep(0.2)
    assert s.claim("task-y", "alice", ttl=5) is True
    time.sleep(0.3)
    assert s.check("task-y", "alice") is True
    # Once the TTL lapses the id is unowned and claimable again.
    assert s.claim("task-z", "alice", ttl=0.1) is True
    time.sleep(0.15)
    assert s.check("task-z", "alice") is False
    assert s.claim("task-z", "bob", ttl=60) is True


if __name__ == "__main__":
    test_proxy_controls()
    test_response_id_claim_or_mask()
    test_owner_only_ttl_refresh()
    print("test_proxy_controls OK")
