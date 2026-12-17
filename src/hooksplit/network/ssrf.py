"""SSRF address classification, private-target policy, and single-resolve DNS guard (INV-04)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from hooksplit.config import is_loopback_host
from hooksplit.exceptions import SSRFBlockedError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
AsyncDNSResolver = Callable[[str, int], Awaitable[Sequence[str]]]

_CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_V4 = ipaddress.ip_network("198.18.0.0/15")
_CLOUD_METADATA_V6 = ipaddress.ip_network("fd00:ec2::/32")


@dataclass(frozen=True, slots=True)
class PrivateTargetPolicy:
    """Compiled operator allowlist for controlled internal Docker/VPC webhook targets."""

    allowed_networks: tuple[IPNetwork, ...] = ()
    allowed_hosts: frozenset[str] = frozenset()
    allowed_host_ports: frozenset[tuple[str, int]] = frozenset()

    @classmethod
    def from_entries(cls, entries: Sequence[str]) -> PrivateTargetPolicy:
        networks: list[IPNetwork] = []
        hosts: set[str] = set()
        host_ports: set[tuple[str, int]] = set()

        for raw in entries:
            item = raw.strip()
            if not item:
                continue
            if "/" in item:
                try:
                    networks.append(ipaddress.ip_network(item, strict=False))
                    continue
                except ValueError as exc:
                    raise ValueError(f"Invalid CIDR in allow_private_targets: {item!r}") from exc

            # Check host:port (excluding bracketless raw IPv6 literals)
            if item.startswith("[") and "]:" in item:
                h_part, _, p_part = item[1:].partition("]:")
                if p_part.isdigit():
                    host_ports.add((h_part.lower(), int(p_part)))
                    continue
            elif item.count(":") == 1:
                h_part, _, p_part = item.partition(":")
                if p_part.isdigit():
                    host_ports.add((h_part.lower(), int(p_part)))
                    continue

            stripped = item.strip("[]").lower()
            try:
                single_ip = ipaddress.ip_address(stripped)
                networks.append(ipaddress.ip_network(f"{single_ip}/{single_ip.max_prefixlen}"))
            except ValueError:
                hosts.add(stripped)

        return cls(
            allowed_networks=tuple(networks),
            allowed_hosts=frozenset(hosts),
            allowed_host_ports=frozenset(host_ports),
        )

    def permits(self, *, host: str, port: int, addr: IPAddress) -> bool:
        norm_host = host.strip("[]").lower()
        if norm_host in self.allowed_hosts:
            return True
        if (norm_host, port) in self.allowed_host_ports:
            return True
        check_addr = _unwrap_embedded_ipv4(addr)
        for net in self.allowed_networks:
            if check_addr.version == net.version and check_addr in net:
                return True
        return False


def _unwrap_embedded_ipv4(addr: IPAddress) -> IPAddress:
    """Extract embedded IPv4 from IPv4-mapped (::ffff:x.x.x.x) or 6to4 (2002::/16) IPv6."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
    return addr


def is_forbidden_target_ip(addr: IPAddress) -> tuple[bool, str]:
    """Return (is_forbidden, reason) for non-public IPv4 and IPv6 addresses (T-01..T-03)."""
    effective = _unwrap_embedded_ipv4(addr)

    if effective.is_unspecified:
        return True, "unspecified address (0.0.0.0 / ::)"
    if effective.is_loopback:
        return True, "loopback address"
    if effective.is_link_local:
        return True, "link-local / cloud metadata address"
    if effective.is_multicast:
        return True, "multicast address"

    if isinstance(effective, ipaddress.IPv4Address):
        if effective in _CGNAT_V4:
            return True, "carrier-grade NAT address (100.64.0.0/10)"
        if effective in _BENCHMARK_V4:
            return True, "benchmark network address (198.18.0.0/15)"
        if effective.is_private:
            return True, "private RFC1918 / non-global IPv4 address"
        if effective.is_reserved or not effective.is_global:
            return True, "reserved / non-global IPv4 address"
    else:
        if effective in _CLOUD_METADATA_V6:
            return True, "cloud metadata IPv6 address"
        if effective.is_private:
            return True, "unique-local / private IPv6 address"
        if effective.is_reserved or not effective.is_global:
            return True, "reserved / non-global IPv6 address"

    return False, ""


def validate_outbound_url_syntax(url: str) -> tuple[str, str, int]:
    """Validate HTTP(S) URL syntax and reject embedded credentials or invalid ports."""
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Blocked non-HTTP(S) target scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SSRFBlockedError("Target URL is missing a valid hostname")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Target URL must not embed userinfo credentials")
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Target URL contains invalid port: {exc}") from exc
    if not (1 <= port <= 65535):
        raise SSRFBlockedError(f"Target URL port out of range: {port}")
    return parsed.scheme, parsed.hostname, port


def validate_loopback_only_url(url: str) -> str:
    """Strictly verify a local replay URL targets http://localhost or loopback IP (INV-06)."""
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme != "http":
        raise SSRFBlockedError("Local replay custom_url must use 'http://' on a loopback interface")
    if not parsed.hostname or not is_loopback_host(parsed.hostname):
        raise SSRFBlockedError(
            f"Local replay custom_url must target localhost/127.0.0.1/::1, got {parsed.hostname!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("Local replay URL must not embed credentials")
    try:
        port = parsed.port if parsed.port is not None else 80
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid port in local replay URL: {exc}") from exc
    if not (1 <= port <= 65535):
        raise SSRFBlockedError(f"Port out of range in local replay URL: {port}")
    return cleaned


async def default_async_dns_resolver(host: str, port: int) -> Sequence[str]:
    """Resolve hostname via OS getaddrinfo on the running asyncio event loop."""
    clean_host = host.strip("[]")
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            clean_host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {clean_host!r}: {exc}") from exc

    resolved: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0]).split("%", 1)[0]  # strip IPv6 zone index if present
        if ip_str not in seen:
            seen.add(ip_str)
            resolved.append(ip_str)
    return resolved


def validate_resolved_ips(
    raw_ips: Sequence[str],
    *,
    host: str,
    port: int,
    policy: PrivateTargetPolicy,
) -> list[IPAddress]:
    """Validate every resolved IP record; fail closed if any record is forbidden (T-02, T-03)."""
    if not raw_ips:
        raise SSRFBlockedError(f"Host {host!r} resolved to zero IP addresses")

    validated: list[IPAddress] = []
    for raw_ip in raw_ips:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise SSRFBlockedError(f"Invalid resolved IP {raw_ip!r} for {host!r}") from exc

        forbidden, reason = is_forbidden_target_ip(addr)
        if forbidden and not policy.permits(host=host, port=port, addr=addr):
            raise SSRFBlockedError(
                f"Blocked outbound connection to {host}:{port} -> {addr} ({reason})"
            )
        validated.append(addr)
    return validated
