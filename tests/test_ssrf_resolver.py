"""DNS-resolution SSRF screen: hostnames that resolve to internal IPs.

Proves the fix for the hostname/DNS-rebinding gap — a URL like
``https://internal.example/`` passes the string gate but must be refused when it
resolves to a private/metadata address. Uses a stubbed resolver, never real DNS.

    python tests/test_ssrf_resolver.py
"""

import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import algovoi_waf.resolver as resolver
from algovoi_waf.gate import FirewallProfile
from algovoi_waf.resolver import ip_is_blocked
from algovoi_waf.serve import make_app


# ── ip_is_blocked unit ──────────────────────────────────────────────────

def test_ip_is_blocked() -> None:
    for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1",
               "169.254.169.254", "100.100.100.200", "0.0.0.0", "::1", "garbage"):
        assert ip_is_blocked(ip), ip            # all internal / metadata / bad
    for ip in ("8.8.8.8", "93.184.216.34", "1.1.1.1"):
        assert not ip_is_blocked(ip), ip        # public


# ── Proxy integration with a stubbed resolver (no real DNS) ──────────────

_FAKE_DNS = {
    "internal.attacker.test": "10.0.0.5",       # rebind target
    "metadata.attacker.test": "169.254.169.254",
    "public.example.test": "93.184.216.34",
}


def _fake_getaddrinfo(host, *a, **k):
    if host in _FAKE_DNS:
        return [(2, 1, 6, "", (_FAKE_DNS[host], 0))]
    raise OSError(f"unexpected host in test: {host}")


def _msg(url):
    return {"jsonrpc": "2.0", "method": "tasks/send", "id": "1",
            "params": {"task": {"id": "t", "message": {"parts": [
                {"type": "text", "text": f"please fetch {url} for me"}]}}}}


def _app():
    # Client-assigned task ids in this fixture, so adopt mode; the default
    # (deny) is exercised in tests/test_object_scope.py.
    app = make_app("http://agent.internal",
                   profile=FirewallProfile(object_scope_unknown_ids="adopt"))
    app.proxy._forward_sync = lambda target, raw: {
        "jsonrpc": "2.0", "id": json.loads(raw).get("id"), "result": {"ok": True}}
    return app


async def _call(app, url):
    scope = {"type": "http", "method": "POST", "path": "/", "headers": []}
    sent = []

    async def receive():
        return {"type": "http.request",
                "body": json.dumps(_msg(url)).encode(), "more_body": False}

    async def send(ev):
        sent.append(ev)

    await app(scope, receive, send)
    return json.loads(sent[1]["body"].decode())


async def _run() -> None:
    app = _app()
    # A hostname resolving to a private IP is blocked (string gate would miss it)
    p = await _call(app, "https://internal.attacker.test/admin")
    assert p.get("error", {}).get("data", {}).get("reject_code") == "REJECT_SSRF_URL", p
    # A hostname resolving to a metadata IP is blocked
    p = await _call(app, "https://metadata.attacker.test/latest")
    assert p.get("error", {}).get("data", {}).get("reject_code") == "REJECT_SSRF_URL", p
    # A hostname resolving to a public IP is allowed through
    p = await _call(app, "https://public.example.test/article")
    assert "result" in p, p


def test_proxy_dns_ssrf() -> None:
    orig = resolver.socket.getaddrinfo
    resolver.socket.getaddrinfo = _fake_getaddrinfo
    try:
        asyncio.run(_run())
    finally:
        resolver.socket.getaddrinfo = orig


if __name__ == "__main__":
    test_ip_is_blocked()
    test_proxy_dns_ssrf()
    print("test_ssrf_resolver OK")
