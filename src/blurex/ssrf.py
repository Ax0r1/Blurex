"""SSRF / outbound-destination validation with DNS pinning (spec 21).

Every server-side outbound connection Blurex makes (LLM provider,
audit webhook) must go through this module.  The old design validated
the DNS answer and then handed the *hostname* to urllib/http.client,
which resolved DNS a second time at connect time -- a hostile or
rebinding DNS server could answer "public" for the check and
"169.254.169.254" (or any internal address) for the connection.
That validation/connection gap is closed here:

* :func:`resolve_destination` resolves a URL's hostname exactly once,
  validates *every* returned IPv4 and IPv6 address, and returns a
  :class:`PinnedDestination` carrying only those validated addresses.
  A mixed public+private answer is refused outright, so a resolver
  cannot smuggle a private address in alongside a public one.
* :func:`pinned_fetch` connects only to a pinned address from that
  validated set.  It never re-resolves the hostname, so DNS changes
  after validation cannot move the connection.  The original hostname
  is preserved where it belongs: the HTTP ``Host`` header, the TLS
  SNI (``server_hostname``) and certificate verification.
* Redirects are never followed by default (the 3xx response is
  returned to the caller).  With ``follow_redirects=True`` each hop
  is resolved, validated and pinned afresh, and credential headers
  are stripped when the origin changes.
* Timeouts bound the whole exchange and responses are size-capped.

Policy: loopback, private, link-local, reserved, multicast,
unspecified and other non-global addresses are refused unless the
operator explicitly opts in with ``allow_private=True`` (controlled
internal deployments, local gateways).  Cloud metadata addresses --
including IPv4-mapped/NAT64/6to4/Teredo embeddings of them -- are
refused even then.  Multicast and unspecified addresses are never
valid unicast destinations and are always refused.

``validate_outbound_url`` keeps its historical signature and return
value for callers that only need a yes/no check, but a check alone
does not pin anything: real connections must use ``pinned_fetch``
(or a destination from ``resolve_destination``), never a fresh
hostname lookup.
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

# Cloud metadata endpoints: AWS/Azure/GCP IMDS, ECS task metadata,
# Alibaba, and the IPv6 IMDS address.  Always refused, even with
# allow_private=True.
_METADATA = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

# Resolver: hostname -> iterable of IP address strings.  Injectable
# so tests (and operators with a trusted resolver) control DNS.
Resolver = Callable[[str], Iterable[str]]

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address

_METHOD_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEADER_NAME_RE = _METHOD_RE
# Hostnames made only of numeric/hex labels (2130706433, 0x7f000001,
# 0177.0.0.1, 127.1) are inet_aton-style IP literals in disguise;
# different resolvers interpret them differently, so refuse them.
_NUMERIC_LABEL_RE = re.compile(r"^(0[xX][0-9a-fA-F]+|[0-9]+)$")
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key",
                      "x-goog-api-key", "proxy-authorization"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


class SsrfError(ValueError):
    """Outbound destination refused by SSRF policy."""


class ResponseTooLargeError(SsrfError):
    """Response body exceeded the caller's size cap."""

    def __init__(self, status: int, limit: int) -> None:
        super().__init__(f"response body exceeds {limit} byte cap")
        self.status = status
        self.limit = limit


def _embedded_ipv4(addr: _Address) -> ipaddress.IPv4Address | None:
    """IPv4 address embedded in a translation/mapped IPv6 address."""
    if not isinstance(addr, ipaddress.IPv6Address):
        return None
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]
    # NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    # embed the IPv4 destination in the low 32 bits.
    packed = addr.packed
    if packed[:12] == bytes.fromhex("0064ff9b0000000000000000") or \
            packed[:6] == bytes.fromhex("0064ff9b0001"):
        return ipaddress.IPv4Address(packed[12:])
    return None


def _is_metadata(addr: _Address) -> bool:
    if addr in _METADATA:
        return True
    embedded = _embedded_ipv4(addr)
    return embedded is not None and embedded in _METADATA


def _is_blocked_address(addr: _Address, allow_private: bool) -> bool:
    if _is_metadata(addr):
        return True
    # Never a valid unicast destination, opt-in or not.
    if addr.is_multicast or addr.is_unspecified:
        return True
    if getattr(addr, "scope_id", None):
        return True  # zone-scoped addresses are local by definition
    embedded = _embedded_ipv4(addr)
    if embedded is not None and _is_blocked_address(embedded, allow_private):
        return True
    if (addr.is_loopback or addr.is_private or addr.is_link_local
            or addr.is_reserved or not addr.is_global):
        return not allow_private
    return False


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM,
                               proto=socket.IPPROTO_TCP)
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def _normalise_host(raw: str) -> str:
    """Lower-case, strip a trailing root dot, IDNA-encode."""
    host = raw.strip().lower().rstrip(".")
    if ":" in host:  # literal IPv6, validated by ipaddress upstream
        return host
    if not host or len(host) > 253:
        raise SsrfError("invalid destination hostname")
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-")
           or label.endswith("-")
           or not all(c.isalnum() or c in "-_" for c in label)
           for label in labels):
        raise SsrfError("invalid destination hostname")
    if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
        raise SsrfError("numeric IP-literal hostname forms are not allowed")
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise SsrfError("invalid destination hostname") from None


@dataclass(frozen=True)
class PinnedDestination:
    """A URL whose destination addresses are resolved and validated.

    ``addresses`` is the complete validated set; a connection may use
    any of them and nothing else.  ``host`` is the original (IDNA)
    hostname, kept for the Host header, TLS SNI and certificate
    verification even though the socket connects to a pinned IP.
    """

    url: str
    scheme: str
    host: str
    port: int
    addresses: tuple[_Address, ...]
    path_query: str = "/"
    explicit_port: bool = False
    # Policy the addresses were validated under; re-checked before
    # connecting so a hand-built destination cannot smuggle a
    # private/metadata address past resolve_destination.
    allow_private: bool = False

    @property
    def use_tls(self) -> bool:
        return self.scheme == "https"

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.explicit_port:
            return f"{host}:{self.port}"
        return host

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


def resolve_destination(url: str, *,
                        allowed_schemes: tuple[str, ...] = ("https",),
                        allow_private: bool = False,
                        allowlist_hosts: Iterable[str] | None = None,
                        resolver: Resolver | None = None,
                        ) -> PinnedDestination:
    """Resolve + validate ``url`` once; return the pinned destination.

    Every address the resolver returns (IPv4 and IPv6) must pass
    policy; one bad address refuses the whole destination, so mixed
    public/private answers never reach the connector.
    """
    if not url or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise SsrfError("invalid destination URL")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {s.lower() for s in allowed_schemes}:
        raise SsrfError(
            f"scheme {parsed.scheme!r} not allowed; expected "
            + "/".join(allowed_schemes))
    if scheme not in _DEFAULT_PORTS:
        raise SsrfError(f"scheme {parsed.scheme!r} is not http/https")
    if parsed.username or parsed.password:
        raise SsrfError("credentials in URL are not allowed")
    if not parsed.hostname:
        raise SsrfError("invalid destination hostname")
    try:
        explicit_port = parsed.port
    except ValueError:
        raise SsrfError("invalid destination port") from None
    port = explicit_port if explicit_port is not None \
        else _DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise SsrfError("invalid destination port")

    raw_host = parsed.hostname.strip().lower()
    try:
        literal: _Address | None = ipaddress.ip_address(raw_host)
    except ValueError:
        literal = None
    host = raw_host if literal is not None else _normalise_host(raw_host)

    if allowlist_hosts is not None:
        allowed = set()
        for entry in allowlist_hosts:
            entry = entry.strip().lower().rstrip(".").strip("[]")
            if entry:
                try:
                    allowed.add(_normalise_host(entry))
                except SsrfError:
                    allowed.add(entry)
        if host not in allowed:
            raise SsrfError("destination host is not on the allowlist")

    if literal is not None:
        addresses: tuple[_Address, ...] = (literal,)
    elif host == "localhost" or host.endswith(".localhost"):
        if not allow_private:
            raise SsrfError("localhost destination requires explicit opt-in")
        # Pin loopback directly; never ask DNS what localhost means.
        addresses = (ipaddress.ip_address("127.0.0.1"),
                     ipaddress.ip_address("::1"))
    else:
        resolve = resolver or (lambda h: _default_resolver(h, port))
        try:
            raw_addresses = list(resolve(host))
        except SsrfError:
            raise
        except Exception as exc:  # DNS failure of any flavour
            raise SsrfError(
                f"destination hostname does not resolve: {exc}") from exc
        if not raw_addresses:
            raise SsrfError("destination hostname does not resolve")
        validated: list[_Address] = []
        for raw in raw_addresses:
            try:
                addr = ipaddress.ip_address(str(raw).strip())
            except ValueError:
                raise SsrfError(
                    "resolver returned an invalid address") from None
            if addr not in validated:
                validated.append(addr)
        addresses = tuple(validated)

    for addr in addresses:
        if _is_blocked_address(addr, allow_private):
            raise SsrfError(
                "destination resolves to a private/reserved/metadata "
                "address")

    path = urllib.parse.quote(
        parsed.path or "/",
        safe="/%:@&=+$,;~*!()'[]-._")
    if parsed.query:
        path += "?" + urllib.parse.quote(
            parsed.query, safe="/%:@&=+$,;~*!()'[]-._?|")
    return PinnedDestination(
        url=url, scheme=scheme, host=host, port=port,
        addresses=addresses, path_query=path,
        explicit_port=explicit_port is not None,
        allow_private=allow_private)


def validate_outbound_url(url: str, *,
                          allowed_schemes: tuple[str, ...] = ("https",),
                          allow_private: bool = False,
                          allowlist_hosts: Iterable[str] | None = None,
                          resolver: Resolver | None = None) -> str:
    """Return the URL if the destination is allowed, else SsrfError.

    Backward-compatible check-only API.  It does not pin the
    connection; use :func:`pinned_fetch` for real traffic so the
    validated addresses are the ones actually connected to.
    """
    resolve_destination(url, allowed_schemes=allowed_schemes,
                        allow_private=allow_private,
                        allowlist_hosts=allowlist_hosts,
                        resolver=resolver)
    return url


@dataclass(frozen=True)
class PinnedResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    destination: PinnedDestination
    connected_address: _Address

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None


# Connector: (destination, pinned address, timeout) -> socket-like
# object with sendall()/makefile('rb')/settimeout()/close().  The
# default connector is the only place a real socket is opened, and it
# is handed a validated IP, never a hostname.  Injectable for tests.
Connector = Callable[[PinnedDestination, _Address, float], Any]


def open_pinned_connection(destination: PinnedDestination,
                           address: _Address, timeout: float, *,
                           ssl_context: ssl.SSLContext | None = None,
                           ) -> Any:
    """Open one socket to a pinned IP, TLS-wrapped for https.

    SNI and certificate verification use the original hostname
    (``server_hostname=destination.host``) even though the TCP
    connection goes to the validated IP address.
    """
    raw = socket.create_connection((str(address), destination.port),
                                   timeout=timeout)
    if not destination.use_tls:
        return raw
    context = ssl_context or ssl.create_default_context()
    try:
        return context.wrap_socket(raw, server_hostname=destination.host)
    except Exception:
        raw.close()
        raise


def _build_request(destination: PinnedDestination, method: str,
                   headers: Mapping[str, str] | None,
                   body: bytes | None) -> bytes:
    if not _METHOD_RE.match(method):
        raise SsrfError("invalid HTTP method")
    lines = [f"{method} {destination.path_query} HTTP/1.1"]
    supplied = {}
    for name, value in (headers or {}).items():
        if not _HEADER_NAME_RE.match(name):
            raise SsrfError("invalid header name")
        value = str(value)
        if any(c in value for c in "\r\n") or \
                any(ord(c) < 0x20 and c != "\t" for c in value):
            raise SsrfError("invalid header value")
        supplied[name.lower()] = (name, value)
    # Host always comes from the validated URL, never from callers,
    # so it cannot disagree with the pinned destination / SNI.
    lines.append(f"Host: {destination.host_header}")
    for lower, (name, value) in supplied.items():
        if lower in ("host", "content-length", "connection",
                     "transfer-encoding"):
            continue
        lines.append(f"{name}: {value}")
    if "accept-encoding" not in supplied:
        lines.append("Accept-Encoding: identity")
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    head = "\r\n".join(lines).encode("utf-8") + b"\r\n\r\n"
    return head + (body or b"")


def _fetch_once(destination: PinnedDestination, method: str,
                headers: Mapping[str, str] | None, body: bytes | None,
                timeout: float, max_response_bytes: int,
                connector: Connector | None,
                ssl_context: ssl.SSLContext | None) -> PinnedResponse:
    if destination.scheme not in _DEFAULT_PORTS \
            or not destination.addresses \
            or not 1 <= destination.port <= 65535:
        raise SsrfError("invalid pinned destination")
    for addr in destination.addresses:
        if _is_blocked_address(addr, destination.allow_private):
            raise SsrfError(
                "destination resolves to a private/reserved/metadata "
                "address")
    request = _build_request(destination, method, headers, body)
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    # Fail over only across the validated set, and only while
    # connecting (before the request is sent), so a retry can never
    # duplicate a request the server already saw.
    for address in destination.addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("pinned fetch timed out before connecting")
        try:
            if connector is not None:
                sock = connector(destination, address, remaining)
            else:
                sock = open_pinned_connection(
                    destination, address, remaining,
                    ssl_context=ssl_context)
        except OSError as exc:
            last_error = exc
            continue
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("pinned fetch timed out")
            sock.settimeout(remaining)
            sock.sendall(request)
            response = http.client.HTTPResponse(sock, method=method)
            response.begin()
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("pinned fetch timed out")
                sock.settimeout(remaining)
                chunk = response.read(
                    min(65536, max_response_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_response_bytes:
                    raise ResponseTooLargeError(response.status,
                                                max_response_bytes)
                chunks.append(chunk)
            return PinnedResponse(
                status=response.status,
                headers=tuple(response.getheaders()),
                body=b"".join(chunks),
                destination=destination,
                connected_address=address)
        finally:
            try:
                sock.close()
            except Exception:
                pass
    assert last_error is not None  # addresses is never empty
    raise last_error


def pinned_fetch(url: str | PinnedDestination, *,
                 method: str = "GET",
                 headers: Mapping[str, str] | None = None,
                 body: bytes | str | None = None,
                 timeout: float = 30.0,
                 max_response_bytes: int = 2_000_000,
                 allowed_schemes: tuple[str, ...] = ("https",),
                 allow_private: bool = False,
                 allowlist_hosts: Iterable[str] | None = None,
                 resolver: Resolver | None = None,
                 connector: Connector | None = None,
                 ssl_context: ssl.SSLContext | None = None,
                 follow_redirects: bool = False,
                 max_redirects: int = 5) -> PinnedResponse:
    """Fetch ``url`` connecting only to validated, pinned addresses.

    Redirects are NOT followed by default: a 3xx response is returned
    as-is and its ``Location`` is never connected to.  With
    ``follow_redirects=True`` every hop is re-resolved, re-validated
    and re-pinned under the same policy, and credential headers are
    stripped when the origin changes.

    Passing a :class:`PinnedDestination` fetches exactly the
    addresses validated earlier, with no new DNS lookup at all.
    """
    if timeout <= 0:
        raise SsrfError("timeout must be positive")
    if max_response_bytes < 0:
        raise SsrfError("max_response_bytes must not be negative")
    method = method.upper()
    payload = body.encode("utf-8") if isinstance(body, str) else body
    current_headers: dict[str, str] = dict(headers or {})
    destination = url if isinstance(url, PinnedDestination) else \
        resolve_destination(url, allowed_schemes=allowed_schemes,
                            allow_private=allow_private,
                            allowlist_hosts=allowlist_hosts,
                            resolver=resolver)
    for hop in range(max_redirects + 1):
        response = _fetch_once(destination, method, current_headers,
                               payload, timeout, max_response_bytes,
                               connector, ssl_context)
        location = response.header("Location")
        if not follow_redirects or response.status not in _REDIRECT_STATUSES \
                or not location:
            return response
        if hop >= max_redirects:
            raise SsrfError("too many redirects")
        next_url = urllib.parse.urljoin(destination.url, location)
        # Re-resolve, re-validate, re-pin: the redirect target gets
        # no trust from the hop that pointed at it.
        next_destination = resolve_destination(
            next_url, allowed_schemes=allowed_schemes,
            allow_private=allow_private,
            allowlist_hosts=allowlist_hosts, resolver=resolver)
        if destination.use_tls and not next_destination.use_tls:
            raise SsrfError("redirect downgrades https to http")
        if response.status == 303 or (
                response.status in (301, 302)
                and method not in ("GET", "HEAD")):
            method, payload = "GET", None
            current_headers = {
                k: v for k, v in current_headers.items()
                if k.lower() not in ("content-type", "content-length")}
        if next_destination.origin != destination.origin:
            current_headers = {
                k: v for k, v in current_headers.items()
                if k.lower() not in _SENSITIVE_HEADERS}
        destination = next_destination
    raise SsrfError("too many redirects")  # pragma: no cover
