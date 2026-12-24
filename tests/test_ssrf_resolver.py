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


def test_ip_is_blocked_cgnat_and_ipv6_wrapped() -> None:
    """CGNAT and IPv4-in-IPv6 forms are judged by the address they carry."""
    for ip in ("100.64.0.1", "100.127.255.254", "::ffff:127.0.0.1",
               "::ffff:100.64.0.1", "::ffff:169.254.169.254",
               "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "fec0::1"):
        assert ip_is_blocked(ip), ip


def test_gate_ssrf_covers_ipv6_literals_and_any_scheme() -> None:
    """The pure gate refuses bracketed IPv6 literals and non-http schemes."""
    from algovoi_waf.gate import FirewallError, gate_message
    for url in ("https://[::1]/", "https://[64:ff9b::a9fe:a9fe]/",
                "gopher://example.test/", "file:///etc/passwd"):
        try:
            gate_message(_msg(url), FirewallProfile())
            raise AssertionError(f"gate accepted {url}")
        except FirewallError as exc:
            assert exc.code == "REJECT_SSRF_URL", (url, exc.code)


def test_screen_message_walks_keys_and_caps_hosts() -> None:
    """URLs in dict keys are screened; more hosts than the cap fails closed."""
    from algovoi_waf.resolver import _MAX_HOSTS, screen_message
    orig = resolver.socket.getaddrinfo
    resolver.socket.getaddrinfo = _fake_getaddrinfo
    try:
        hit = screen_message({"https://internal.attacker.test/x": "ok"})
    finally:
        resolver.socket.getaddrinfo = orig
    assert hit is not None and hit[0] == "internal.attacker.test", hit
    many = {"a": [f"https://h{i}.example.test/" for i in range(_MAX_HOSTS + 1)]}
    hit = screen_message(many)
    assert hit is not None and "too many URL hosts" in hit[1], hit


def test_screen_message_dns_timeout_fails_closed() -> None:
    """A resolver that hangs past the deadline is refused, not waited on."""
    import time as _time
    from algovoi_waf.resolver import screen_message

    def slow(host, *a, **k):
        _time.sleep(0.5)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    orig = resolver.socket.getaddrinfo
    resolver.socket.getaddrinfo = slow
    try:
        hit = screen_message(_msg("https://slow.example.test/"), timeout=0.05)
    finally:
        resolver.socket.getaddrinfo = orig
    assert hit is not None and "timed out" in hit[1], hit


if __name__ == "__main__":
    test_ip_is_blocked()
    test_ip_is_blocked_cgnat_and_ipv6_wrapped()
    test_gate_ssrf_covers_ipv6_literals_and_any_scheme()
    test_screen_message_walks_keys_and_caps_hosts()
    test_screen_message_dns_timeout_fails_closed()
    test_proxy_dns_ssrf()
    print("test_ssrf_resolver OK")
