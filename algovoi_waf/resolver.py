"""Forward-time SSRF screen: resolve URL hosts and reject internal addresses.

The stateless gate (`gate_message`) blocks IP-literal private/metadata URLs by
string match. That leaves a hole: ``https://internal.example/`` is a hostname,
not an IP literal, so it passes the gate but may resolve to 10.x / 127.x /
169.254.169.254. This screen closes it by actually resolving each URL host and
rejecting if any resolved address is private, loopback, link-local, reserved,
multicast, unspecified, shared (CGNAT), or a known cloud-metadata endpoint.

It does DNS I/O and is non-deterministic, so it lives in the proxy layer, never
in the pure gate. It also reduces (does not fully eliminate) DNS-rebinding: a
host that is internal at screen time is refused; a rebind between our resolve
and the downstream agent's own resolve is out of our control and documented.

Bounded: unique hosts only, capped, so a message packed with URLs cannot fan
out into unbounded DNS lookups — and a message that exceeds the cap is REFUSED
(fail closed), never silently screened only up to the cap. The lookups run side
by side in daemon threads under ONE deadline for the whole message, so neither a
hanging resolver nor a list of slow hosts can pin a request.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from typing import Any

from algovoi_waf.urls import host_readings, iter_hosts, sibling_text_runs

_METADATA_IPS: frozenset[str] = frozenset({"169.254.169.254", "100.100.100.200"})
_METADATA_HOSTNAMES: frozenset[str] = frozenset({"metadata.google.internal"})
_MAX_HOSTS = 20   # cap DNS fan-out per message; more hosts = refuse
_DNS_TIMEOUT = 5.0  # seconds for all of a message's lookups together


def _addr_is_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        not addr.is_global or addr.is_private or addr.is_loopback
        or addr.is_link_local or addr.is_reserved or addr.is_multicast
        or addr.is_unspecified or getattr(addr, "is_site_local", False)
        or str(addr) in _METADATA_IPS
    )


def ip_is_blocked(ip: str) -> bool:
    """True if *ip* is an internal/metadata address that must not be reached.

    Decided on the parsed address, not on text: ``not is_global`` covers
    CGNAT (100.64.0.0/10), documentation/benchmark ranges and the other
    non-public blocks, and IPv4-mapped, 6to4 and Teredo IPv6 forms are
    unwrapped so the embedded IPv4 address is what gets judged.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True   # unparseable -> fail closed
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            candidates.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            candidates.append(addr.sixtofour)
        if addr.teredo is not None:
            candidates.extend(addr.teredo)
    return any(_addr_is_blocked(a) for a in candidates)


def _hosts_in(message: Any) -> dict[tuple[str, ...], bool]:
    """Every unique URL host anywhere in *message* (keys included), uncapped.

    A key holds the names one host may stand for: "https://a.example" running
    straight on into Chinese text is either of two names.  The value is True when
    one of them must resolve.  A host seen only inside another URL's path or
    query (an archive link, a redirect parameter), or only by some clients, is
    still refused when it resolves to a blocked address, but may be a dead link.
    """
    hosts: dict[tuple[str, ...], bool] = {}
    seen_obj: set[int] = set()

    def _take(text: str) -> None:
        for host, lookup in iter_hosts(text):
            # Folded, because "%69nternal.example" fails to resolve here and is
            # "internal.example" to the client that fetches it.
            names = host_readings(host) if lookup is not None else ()
            if names:
                hosts[names] = hosts.get(names, False) or bool(lookup)

    def walk(o: Any) -> None:
        oid = id(o)
        if oid in seen_obj:
            return
        seen_obj.add(oid)
        if isinstance(o, str):
            _take(o)
        elif isinstance(o, dict):
            for k, v in o.items():
                if isinstance(k, str):
                    _take(k)
                walk(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v)

    walk(message)
    # "https://example.com" + ".internal.example/" names a third host once joined.
    for run in sibling_text_runs(message):
        for host, lookup in iter_hosts("".join(run)):
            names = host_readings(host) if lookup is not None else ()
            if names:
                hosts.setdefault(names, False)
    return hosts


_TIMED_OUT = "DNS resolution timed out (fail closed)"
_UNRESOLVABLE = "unresolvable host (fail closed)"


def _resolve_all(hosts: list[str], timeout: float) -> dict[str, tuple[list[Any], str | None]]:
    """Resolve *hosts* side by side, all under one *timeout*.

    Maps each host to (infos, None), or ([], reason) on failure or timeout.
    Daemon threads are used rather than a ThreadPoolExecutor so a resolver
    that never returns cannot keep the interpreter alive at exit.
    """
    boxes: dict[str, dict[str, Any]] = {host: {} for host in hosts}

    def work(host: str, box: dict[str, Any]) -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, None)
        except BaseException as exc:  # noqa: BLE001 - carried back to caller
            box["error"] = exc

    threads = [threading.Thread(target=work, args=item, name="waf-dns-screen", daemon=True)
               for item in boxes.items()]
    deadline = time.monotonic() + timeout
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))

    out: dict[str, tuple[list[Any], str | None]] = {}
    for host, box in boxes.items():
        if "infos" in box:
            out[host] = (box["infos"] or [], None)
        else:
            out[host] = ([], _UNRESOLVABLE if "error" in box else _TIMED_OUT)
    return out


def screen_message(message: Any, *, timeout: float = _DNS_TIMEOUT) -> tuple[str, str] | None:
    """Resolve every URL host in *message*; return (host, reason) for the first
    that is refused, or ``None`` if all clear.

    Fails closed: an unresolvable host, a DNS timeout, and a message naming
    more than ``_MAX_HOSTS`` distinct hosts are all reported as blocked.
    """
    hosts = _hosts_in(message)
    if len(hosts) > _MAX_HOSTS:
        return (list(hosts)[_MAX_HOSTS][0],
                f"too many URL hosts to screen ({len(hosts)} > {_MAX_HOSTS}; fail closed)")
    names = list(dict.fromkeys(name for host in hosts for name in host))
    for name in names:
        if name in _METADATA_HOSTNAMES:
            return (name, "cloud metadata hostname")
    # An IP literal still gets validated (defence in depth with the gate).
    resolved = _resolve_all(names, timeout)
    for name, (infos, failure) in resolved.items():
        if failure == _TIMED_OUT:
            return (name, failure)
        for info in infos:
            ip = info[4][0]
            if ip_is_blocked(ip):
                return (name, f"resolves to blocked address {ip}")
    for host, required in hosts.items():
        if required and all(resolved[name][1] is not None for name in host):
            return (host[0], _UNRESOLVABLE)
    return None
