"""Forward-time SSRF screen: resolve URL hosts and reject internal addresses.

The stateless gate (`gate_message`) blocks IP-literal private/metadata URLs by
string match. That leaves a hole: ``https://internal.example/`` is a hostname,
not an IP literal, so it passes the gate but may resolve to 10.x / 127.x /
169.254.169.254. This screen closes it by actually resolving each URL host and
rejecting if any resolved address is private, loopback, link-local, reserved,
multicast, unspecified, or a known cloud-metadata endpoint.

It does DNS I/O and is non-deterministic, so it lives in the proxy layer, never
in the pure gate. It also reduces (does not fully eliminate) DNS-rebinding: a
host that is internal at screen time is refused; a rebind between our resolve
and the downstream agent's own resolve is out of our control and documented.

Bounded: unique hosts only, capped, so a message packed with URLs cannot fan
out into unbounded DNS lookups.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlsplit

_URL_RE = re.compile(r"https?://[^\s<>\"'{}|\\^`\[\]]+", re.I)
_METADATA_IPS: frozenset[str] = frozenset({"169.254.169.254", "100.100.100.200"})
_MAX_HOSTS = 20   # cap DNS fan-out per message


def ip_is_blocked(ip: str) -> bool:
    """True if *ip* is an internal/metadata address that must not be reached."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True   # unparseable -> fail closed
    return bool(
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_reserved or addr.is_multicast or addr.is_unspecified
        or str(addr) in _METADATA_IPS
    )


def _hosts_in(message: Any) -> list[str]:
    hosts: list[str] = []
    seen_obj: set[int] = set()
    seen_host: set[str] = set()

    def walk(o: Any) -> None:
        oid = id(o)
        if oid in seen_obj:
            return
        seen_obj.add(oid)
        if isinstance(o, str):
            for url in _URL_RE.findall(o):
                try:
                    host = urlsplit(url).hostname
                except ValueError:
                    host = None
                if host and host not in seen_host:
                    seen_host.add(host)
                    hosts.append(host)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v)

    walk(message)
    return hosts[:_MAX_HOSTS]


def screen_message(message: Any) -> tuple[str, str] | None:
    """Resolve every URL host in *message*; return (host, reason) for the first
    that resolves to a blocked address, or ``None`` if all clear.

    Fails closed: an unresolvable host is treated as blocked.
    """
    for host in _hosts_in(message):
        # An IP literal still gets validated (defence in depth with the gate).
        try:
            infos = socket.getaddrinfo(host, None)
        except (socket.gaierror, UnicodeError, OSError):
            return (host, "unresolvable host (fail closed)")
        for info in infos:
            ip = info[4][0]
            if ip_is_blocked(ip):
                return (host, f"resolves to blocked address {ip}")
    return None
