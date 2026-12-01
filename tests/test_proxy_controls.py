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


def test_proxy_controls() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    test_proxy_controls()
    print("test_proxy_controls OK")
