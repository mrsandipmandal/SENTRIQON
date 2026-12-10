"""Egress enforcement for scanner workers (spec §8.3).

Workers may only reach destinations inside the approved scope, and never the
cloud metadata service, link-local, loopback or private ranges. DNS is resolved
immediately before a connection and every resolved address is checked, which is
the defence against DNS rebinding.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

Resolver = Callable[[str], list[str]]

# Well-known metadata endpoints, in addition to generic link-local blocking.
_BLOCKED_HOSTNAMES = frozenset(
    {"metadata", "metadata.google.internal", "instance-data", "metadata.azure.internal"}
)
_BLOCKED_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS/GCP/Azure metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba metadata
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS IPv6
    }
)

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

#: WebSocket schemes are reachable only through the same allowlist.
_ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


class EgressDenied(Exception):
    """A destination is outside the approved scope or is unsafe to reach."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def default_resolver(host: str) -> list[str]:
    """Resolve a hostname to all addresses. Empty list on failure."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos})


def ip_is_blocked(ip: _IPAddress, *, allow_private: bool) -> bool:
    if ip in _BLOCKED_IPS:
        return True
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if not allow_private and ip.is_private:
        return True
    return False


@dataclass(frozen=True)
class EgressGuard:
    """Immutable allowlist built from a ``Scope`` record."""

    allowed_hosts: frozenset[str]
    url_prefixes: tuple[str, ...]
    allowed_ports: frozenset[int]
    allow_private: bool = False
    resolver: Resolver = default_resolver

    @classmethod
    def from_scope(cls, scope: object) -> EgressGuard:
        """Build from any object with hosts/url_prefixes/ports attributes."""
        hosts = frozenset(str(h).lower().rstrip(".") for h in getattr(scope, "hosts", []) or [])
        prefixes = tuple(str(p).rstrip() for p in getattr(scope, "url_prefixes", []) or [])
        ports = frozenset(int(p) for p in getattr(scope, "ports", []) or [])
        return cls(
            allowed_hosts=hosts,
            url_prefixes=prefixes,
            allowed_ports=ports,
            allow_private=bool(getattr(scope, "allow_private", False)),
        )

    def _host_allowed(self, url: str, host: str) -> bool:
        if host in self.allowed_hosts:
            return True
        for prefix in self.url_prefixes:
            base = prefix.rstrip("/")
            if url == base or url.startswith(base + "/"):
                return True
        return False

    def check_url(self, url: str) -> str:
        """Return ``url`` if allowed, else raise :class:`EgressDenied`."""
        parts = urlsplit(url)
        if parts.scheme not in _ALLOWED_SCHEMES:
            raise EgressDenied("scheme_not_allowed", f"scheme {parts.scheme!r} is not allowed")
        if parts.username or parts.password:
            raise EgressDenied("userinfo_not_allowed", "credentials in URL are not allowed")
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            raise EgressDenied("missing_host", "URL has no host")

        try:
            port = parts.port or _DEFAULT_PORTS[parts.scheme]
        except ValueError as exc:
            raise EgressDenied("invalid_port", "URL port is invalid") from exc

        if self.allowed_ports and port not in self.allowed_ports:
            raise EgressDenied("port_not_allowed", f"port {port} is not in scope")
        if host in _BLOCKED_HOSTNAMES:
            raise EgressDenied("blocked_host", f"{host} is a metadata host")
        if not self._host_allowed(url, host):
            raise EgressDenied("host_not_in_scope", f"{host} is not in the approved scope")

        try:
            literal_ip: _IPAddress | None = ipaddress.ip_address(host)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if ip_is_blocked(literal_ip, allow_private=self.allow_private):
                raise EgressDenied("blocked_ip", f"{host} is a blocked address")
            return url

        addresses = self.resolver(host)
        if not addresses:
            raise EgressDenied("dns_resolution_empty", f"{host} did not resolve")
        for address in addresses:
            try:
                resolved = ipaddress.ip_address(address)
            except ValueError as exc:
                raise EgressDenied(
                    "dns_invalid_address", "resolver returned an invalid IP"
                ) from exc
            if ip_is_blocked(resolved, allow_private=self.allow_private):
                raise EgressDenied(
                    "resolves_to_blocked_ip", f"{host} resolves to a blocked address"
                )
        return url

    def check_redirect(self, target_url: str) -> str:
        """Every redirect hop must independently pass the allowlist."""
        return self.check_url(target_url)
