"""SSRF / outbound-destination validation (spec section 21).

Every server-side outbound connection Blurex makes (LLM provider,
audit webhook) must pass this check first: scheme allowlist, no
credentials in URL, hostname validation, and every resolved address
must be public unless the operator explicitly allows private targets
for a controlled internal deployment. Cloud metadata addresses are
always refused. Redirects are never followed by callers.

Honest limitation: DNS is validated at check time; a hostile DNS
server could still rebind between validation and connection. Callers
must use short timeouts, no redirects and response caps, and for
high-assurance deployments pin egress at the network layer. This is
documented in docs/SECURITY_GAP_ANALYSIS.md, not hidden.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import Callable, Iterable

_METADATA = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
Resolver = Callable[[str], Iterable[str]]


class SsrfError(ValueError):
    """Outbound destination refused by SSRF policy."""


def _default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _is_blocked_address(addr: ipaddress._BaseAddress,
                        allow_private: bool) -> bool:
    if str(addr) in _METADATA:
        return True
    if addr.is_loopback:
        return not allow_private
    if (addr.is_private or addr.is_link_local or addr.is_reserved
            or addr.is_multicast or addr.is_unspecified):
        return not allow_private
    return False


def validate_outbound_url(url: str, *, allowed_schemes: tuple[str, ...] = ("https",),
                          allow_private: bool = False,
                          allowlist_hosts: Iterable[str] | None = None,
                          resolver: Resolver | None = None) -> str:
    """Return the URL if the destination is allowed, else raise SsrfError."""
    parsed = urllib.parse.urlsplit(url or "")
    if parsed.scheme.lower() not in allowed_schemes:
        raise SsrfError(
            f"scheme {parsed.scheme!r} not allowed; expected "
            + "/".join(allowed_schemes))
    if parsed.username or parsed.password:
        raise SsrfError("credentials in URL are not allowed")
    host = (parsed.hostname or "").strip().lower()
    if not host or len(host) > 253 or any(c in host for c in " \t\r\n/\\@"):
        raise SsrfError("invalid destination hostname")
    if allowlist_hosts is not None:
        allowed = {h.strip().lower() for h in allowlist_hosts if h.strip()}
        if host not in allowed:
            raise SsrfError("destination host is not on the allowlist")
    # Literal IP: validate directly, no DNS involved.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_blocked_address(literal, allow_private):
            raise SsrfError("destination address is private/reserved/metadata")
        return url
    if host in ("localhost",) or host.endswith(".localhost"):
        if not allow_private:
            raise SsrfError("localhost destination requires explicit opt-in")
        return url
    resolve = resolver or _default_resolver
    try:
        addresses = list(resolve(host))
    except OSError as exc:
        raise SsrfError(f"destination hostname does not resolve: {exc}") from exc
    if not addresses:
        raise SsrfError("destination hostname does not resolve")
    for raw in addresses:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            raise SsrfError("resolver returned an invalid address") from None
        if _is_blocked_address(addr, allow_private):
            raise SsrfError(
                "destination resolves to a private/reserved/metadata address")
    return url
