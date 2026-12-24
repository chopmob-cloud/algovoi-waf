"""URL extraction and host reading, shared by the gate and the DNS screen.

One reader for both layers, so a URL the gate cannot see is never one the DNS
screen can, or the other way round.  Four properties matter:

* **Linear time.**  Extraction anchors on ``://`` and looks back a bounded
  distance for the scheme.  Scanning forwards for a scheme instead costs
  quadratic time on a long run of letters, which is a one-request stall.
* **Every URL, not only the first.**  ``https://a.example/,https://10.0.0.1/``
  has no whitespace, so a greedy pattern reads it as one URL with one host.
  Each ``://`` starts its own URL here.
* **Every reading.**  Clients disagree about which host a URL names.
  ``https://a.example\\@10.0.0.1/`` is a.example to a browser and 10.0.0.1 to
  curl, and ``https:/<newline>/10.0.0.1/`` is an error to curl and 10.0.0.1 to
  Node.  :func:`iter_hosts` yields the host each of them would contact.
* **Hosts are read the way clients read them.**  ``2130706433``, ``0x7f.1``,
  ``0177.0.0.1``, full-width digits, an ideographic full stop and a
  percent-encoded host all reach 127.0.0.1 or a metadata address in common
  clients, so they are resolved to an address before being judged.

Pure: no I/O and no DNS.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any, Iterator, NamedTuple
from urllib.parse import unquote

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_SCHEME_LOOKBACK = 32
_SCHEME_TAIL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*\Z")
_REST = re.compile(r"[^\s<>\"'{}|\\^`]*")
_AUTHORITY_END = re.compile(r"[/?#]")
# The same authority without stopping at quotes, brackets and backslashes: what
# a client is handed when the link was cut out of the text at whitespace.
_WIDE_AUTHORITY = re.compile(r"[/\\]*([^ \t\n\r\f\v/?#]*)")

# Shapes a WHATWG-style client repairs into a real URL: https:/host, https:\\host,
# https:///host and https:host.  "https://host" is left to iter_urls.
_LOOSE = re.compile(r"(https?|wss?|ftp):([/\\]*)([^\s/\\?#<>\"'{}|^`]+)", re.I)
# Scheme-relative //host, only where a URL can start (never a // code comment,
# which is followed by a space, or a path such as a//b).
_RELATIVE = re.compile(r"(?:^|[\s\"'(\[=,;<>])//([^\s/\\?#<>\"'{}|^`]+)")
# In prose, "https:443", "HTTP:200", "ws:1.1" and "n //2" are a port, a status, a
# version and a division, not hosts.
_COUNT = re.compile(r"\d{1,5}(?:\.\d{1,5}){0,2}(?!\.?\w)")

# A whole string handed to a client as one URL.  Clients trim the ends, and
# browsers, Node, aiohttp and urllib also drop every tab and line break.
_EDGES = "".join(map(chr, range(0x21))) + "\x85\xa0\u200b\u2028\u2029\ufeff"
_LINE_BREAKS = {ord(c): None for c in "\t\n\r"}
_WHOLE = re.compile(r"(?:(https?|wss?|ftp|file):)?([/\\]*)", re.I)
_WHOLE_FIRST = frozenset("hHwWfF/\\")

# An authority with nothing to disagree about.
_PLAIN = re.compile(r"[\w.\-]*(?::\d*)?", re.ASCII)
# host, then an optional port; and a host with the character that ends it.
# One class, not two alternatives: overlapping ones backtrack exponentially.
_HOST = r"(\[[^\]]*\]?|[^\x00-\x24\x26-\x2c/:-@\[-^`{-\x7f\s]*)"
_HOST_PORT = re.compile(_HOST + r"(?::[\d_]*)?")
_STOPPED = re.compile(r"(?:\A|@)" + _HOST + r"(?::[\d_]*)?((?![\w.%\-@])[\x00-\x7f]|\s)")
# What may follow the host at the very end and still be read as that host:
# punctuation that a link extractor trims, or PHP's "443x", which it reads as 443.
# Scanned by hand, not as a regex: the port and trim classes both take whitespace,
# so two overlapping repeats backtrack quadratically on a long run of it, and one
# 40 KB URL stalled the gate for tens of seconds.
_PORT_TAIL = frozenset("0123456789_+-")
_TRIM_TAIL = frozenset(".,;:!?*~'")
_PHP_PORT = re.compile(r":\d.{0,4}\Z", re.S)


def _is_trimmed_tail(rest: str) -> bool:
    """True when *rest* is a port and trailing punctuation only (linear time)."""
    if not rest:
        return True
    if _PHP_PORT.fullmatch(rest):
        return True
    i = 1 if rest.startswith(":") else 0
    if i:
        while i < len(rest) and (rest[i].isspace() or rest[i] in _PORT_TAIL):
            i += 1
    return all(ch.isspace() or ch in _TRIM_TAIL for ch in rest[i:])
_IPV6 = re.compile(r"[0-9a-f:.]*")
_NAME = re.compile(r"[\w.\-]*")
_ASCII_NAME = re.compile(r"[a-z0-9_.\-]*")
# Characters that domain processing discards (Default_Ignorable_Code_Point), and controls.
_IGNORABLE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]+")


class FoundURL(NamedTuple):
    """One URL.  ``embedded`` marks one carried in another URL's path or query."""

    url: str
    scheme: str
    embedded: bool


class FoundHost(NamedTuple):
    """One host a client would contact.

    ``lookup`` is True when it must resolve, False when it is worth a lookup but
    may be dead, and None when only its spelling counts: too close to prose, or
    too unlikely a reading, to ask DNS about.
    """

    host: str
    lookup: bool | None


def _scan(text: str) -> Iterator[tuple[int, int, int, bool]]:
    """Yield ``(start, colon, end, embedded)`` for every ``scheme://`` in *text*."""
    starts: list[tuple[int, int]] = []          # (scheme start, index of "://")
    mark = text.find("://")
    while mark != -1:
        low = max(0, mark - _SCHEME_LOOKBACK)
        tail = _SCHEME_TAIL.search(text[low:mark])
        if tail is not None:
            start = low + tail.start()
            # JSON carried as text escapes its line breaks: "...\nhttps://".
            if start and text[start - 1] == "\\" and text[start] in "nrt" and mark - start > 1:
                start += 1
            starts.append((start, mark))
        mark = text.find("://", mark + 3)

    run_end = -1                                # end of the outer URL's characters
    for i, (start, mark) in enumerate(starts):
        nested = start < run_end
        body = mark + 3
        if not nested:
            run_end = _REST.match(text, body).end()
        end = run_end
        if i + 1 < len(starts) and starts[i + 1][0] < run_end:
            # Stop at the next URL, but never cut this one's own authority short.
            stop = _AUTHORITY_END.search(text, body, run_end)
            end = max(starts[i + 1][0], stop.start() if stop is not None else run_end)
        yield start, mark, end, nested and text[start - 1] in "=/"


def _as_one_url(text: str) -> tuple[str, str, str] | None:
    """``(scheme, slashes, authority)`` of *text* read whole as one URL.

    None when it is not one.  The scheme is empty for ``//host`` and ``\\\\host``,
    which a client resolves against the page or service it is working on.
    """
    url = text.strip(_EDGES)
    if url[:1] not in _WHOLE_FIRST:
        return None
    url = url.translate(_LINE_BREAKS)
    head = _WHOLE.match(url)
    if not head.group(1) and len(head.group(2)) < 2:
        return None
    stop = _AUTHORITY_END.search(url, head.end())
    authority = url[head.end():stop.start() if stop is not None else None]
    return (head.group(1) or "").lower(), head.group(2), authority


def iter_urls(text: str) -> Iterator[FoundURL]:
    """Yield every ``scheme://`` URL in *text*, including ones glued together,
    and *text* itself when a client given all of it would open it as a URL."""
    for start, mark, end, embedded in _scan(text):
        if end > mark + 3:
            yield FoundURL(text[start:end], text[start:mark].lower(), embedded)
    whole = _as_one_url(text)
    if whole is not None and whole[0] and whole[1]:
        yield FoundURL(f"{whole[0]}:{whole[1]}{whole[2]}", whole[0], False)


def iter_hosts(text: str) -> Iterator[FoundHost]:
    """Yield the host of every URL in *text*, for every way clients read it.

    The host of a URL as written is yielded whatever it is.  In the other
    readings "https:443", "//2" and the template "https://\\1/" are a port, a
    count and a back-reference; a client makes each of them 0.x.x.x, where
    nothing lives, so those are left out.
    """
    if ":" not in text and "//" not in text and "\\" not in text:
        return
    for found, as_written in _readings(text):
        if as_written or not _is_nowhere(found.host):
            yield found


def _is_nowhere(host: str) -> bool:
    return any(a.version == 4 and 0 < int(a) < 1 << 24 for a in host_addresses(host))


def _readings(text: str) -> Iterator[tuple[FoundHost, bool]]:
    yield from _url_hosts(text)

    # Prose that only a reader, or a client given just this part, takes for a URL.
    for match in _LOOSE.finditer(text):
        if not match.group(2) and not _COUNT.match(match.group(3)):
            yield FoundHost(authority_host(match.group(3)), None), False
    for match in _RELATIVE.finditer(text):
        if not _COUNT.match(match.group(1)):
            yield FoundHost(authority_host(match.group(1)), None), False

    joined = text.translate(_LINE_BREAKS)
    if len(joined) != len(text):
        for found, _ in _url_hosts(joined):
            yield FoundHost(found.host, None), False

    whole = _as_one_url(text)
    if whole is not None and whole[0] != "file":
        for host, contacted in _authority_hosts(whole[2]):
            if contacted:
                yield FoundHost(host, False), False


def _url_hosts(text: str) -> Iterator[tuple[FoundHost, bool]]:
    """Hosts of the URLs written out in *text*, each with whether that is the
    plain reading, and of those that clients repair: "https:/host"."""
    for start, mark, end, embedded in _scan(text):
        host = url_host(text[start:end]) if end > mark + 3 else None
        if host:
            yield FoundHost(host, not embedded), True
        authority = _WIDE_AUTHORITY.match(text, mark + 1).group(1)
        if not _PLAIN.fullmatch(authority):
            for host, contacted in _authority_hosts(authority):
                yield FoundHost(host, False if contacted else None), False
    for match in _LOOSE.finditer(text):
        if match.group(2) not in ("", "//"):
            yield FoundHost(authority_host(match.group(3)), True), False


def _authority_hosts(authority: str) -> Iterator[tuple[str, bool]]:
    """Yield ``(host, contacted)`` for each reading of an authority.

    urllib decodes ``%5B::1%5D`` before it reads the host, so an authority with
    escapes is read both ways.
    """
    yield from _split_authority(authority)
    if "%" in authority:
        yield from _split_authority(unquote(authority))


def _split_authority(authority: str) -> Iterator[tuple[str, bool]]:
    # A client takes what follows the last "@".  curl, Java and PHP read a
    # backslash as text; browsers and Node end the authority there.
    for end in {authority, authority.partition("\\")[0]}:
        last = end.rpartition("@")[2]
        if fold_host(last.partition(":")[0]).endswith(".localhost"):
            yield "localhost", True             # loopback, whatever comes before the dot
        elif _is_trimmed_tail(last[_HOST_PORT.match(last).end(1):]):
            yield authority_host(last), True
    # A link extractor stops at the first character it does not take, so a host
    # counts wherever the character after it has not come up before.  The first
    # index of each stop character is looked up once, not rescanned per match.
    first_seen: dict[str, int] = {}
    for match in _STOPPED.finditer(authority):
        host, stop = match.groups()
        if stop not in first_seen:
            first_seen[stop] = authority.find(stop)
        if host.startswith("[") or first_seen[stop] >= match.start(1):
            yield authority_host(host), stop.isspace() and stop != " "
    first, at, _ = authority.partition("@")
    if at:
        yield authority_host(first), False


def authority_host(authority: str) -> str:
    """Host part of ``user@host:port`` (IPv6 brackets removed)."""
    host = _HOST_PORT.match(authority.rpartition("@")[2]).group(1)
    return host[1:].rstrip("]") if host.startswith("[") else host


def url_host(url: str) -> str | None:
    """Hostname of *url*, or None when it has none."""
    return authority_host(_AUTHORITY_END.split(url.partition("://")[2], maxsplit=1)[0]) or None


def fold_host(host: str) -> str:
    """Fold *host* as a client does before use: percent-decoding, compatibility
    forms, ideographic full stops, ignorable characters, case, trailing dots."""
    if not host.isascii() or not host.isprintable() or "%" in host:
        host = unicodedata.normalize("NFKC", unquote(host)).replace("\u3002", ".")
        host = _IGNORABLE.sub("", host)
    return host.strip().lower().rstrip("._-")


def host_readings(host: str) -> tuple[str, ...]:
    """The folded names *host* may stand for, without the punctuation and the
    following words that prose leaves attached to a link."""
    name = fold_host(host)
    if ":" in name and host_addresses(name):    # IPv6
        return (name,)
    if not name.isascii() or not _NAME.fullmatch(name):
        # Chinese and Japanese run straight on from a link: "见https://a.example获取".
        names = [pattern.match(name).group().rstrip("._-") for pattern in (_NAME, _ASCII_NAME)]
        return tuple(dict.fromkeys(n for n in names if n))
    return (name,) if name else ()


def host_addresses(host: str) -> list[IPAddress]:
    """Every address *host* denotes as a literal, or ``[]`` for a name.

    More than one result means clients disagree (``010.0.0.1`` is 8.0.0.1 to an
    octal reader and 10.0.0.1 to a decimal one); the caller judges all of them.
    """
    name = fold_host(host)
    if ":" in name:                             # the end may be a zone: fe80::1%eth0
        try:
            return [ipaddress.ip_address(_IPV6.match(name).group())]
        except ValueError:
            return []
    if not name.isascii():                      # Java reads any script's digits
        name = "".join(str(unicodedata.decimal(c, c)) for c in name)
    parts = name.split(".")
    if not 1 <= len(parts) <= 4 or not parts[-1][:1].isdigit():
        return []
    found = {_legacy_ipv4(parts, octal=True)}
    if any(part[0:1] == "0" for part in parts):
        found.add(_legacy_ipv4(parts, octal=False))
    return sorted((a for a in found if a is not None), key=int)


def _legacy_ipv4(parts: list[str], *, octal: bool) -> ipaddress.IPv4Address | None:
    """Read an ``inet_aton`` address: 1-4 parts, each decimal, hex or octal."""
    numbers: list[int] = []
    for part in parts:
        base, digits = 10, part
        if part.startswith("0x"):
            base, digits = 16, part[2:]
        elif octal and len(part) > 1 and part[0] == "0":
            base, digits = 8, part[1:]
        digits = digits.lstrip("0") or "0"      # any amount of zero padding
        if not part or len(digits) > 12 or not (digits.isascii() and digits.isalnum()):
            return None
        try:
            numbers.append(int(digits, base))
        except ValueError:
            return None
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = last
    for i, n in enumerate(head):
        value += n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def sibling_text_runs(obj: Any, _seen: set[int] | None = None) -> Iterator[list[str]]:
    """Yield runs of adjacent sibling strings that a downstream model joins.

    A2A ``parts`` is a list of part objects each carrying ``text``; tool results
    also arrive as a list of plain strings.  Each member contributes its own text
    (a ``str``, or a dict's ``text`` string); any other member ends the run.
    Single-member runs are skipped because every string is already scanned on its
    own.  A phrase or an address split across two siblings is never whole in any
    single string, so it must be scanned rejoined.
    """
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return
    _seen.add(oid)
    if isinstance(obj, dict):
        for v in obj.values():
            yield from sibling_text_runs(v, _seen)
    elif isinstance(obj, (list, tuple)):
        run: list[str] = []
        for v in obj:
            if isinstance(v, str):
                text: str | None = v
            elif isinstance(v, dict) and isinstance(v.get("text"), str):
                text = v["text"]
            else:
                text = None
            if text is None:
                if len(run) > 1:
                    yield run
                run = []
            else:
                run.append(text)
            yield from sibling_text_runs(v, _seen)
        if len(run) > 1:
            yield run
