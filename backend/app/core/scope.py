"""
Scope enforcement module — the ONLY place where host/IP/port validation lives.
Every scanner module must route traffic through ScopeEnforcingClient, never
talk to targets directly.

Guardrails enforced here:
  1. Host/IP must be in the declared scope allowlist.
  2. Cloud metadata & link-local addresses are ALWAYS blocked (even when allow_internal=True).
  3. RFC-1918 & loopback addresses are blocked unless scope.allow_internal is True.
  4. Port must be in allowed_ports (or allowlist is "*").
  5. DNS resolution returns a pinned IP that is re-used by the TCP transport (prevents DNS rebinding).
  6. Re-checked on every redirect / crawl link before the request is made.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Set
from urllib.parse import urlparse

# ── Unconditionally blocked (metadata, link-local, unspecified, multicast) ────
_ALWAYS_BLOCKED_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),    # link-local / AWS/GCP/Azure metadata
    ipaddress.ip_network("0.0.0.0/8"),         # unspecified / "this network"
    ipaddress.ip_network("224.0.0.0/4"),       # multicast
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::/32"),     # AWS IPv6 metadata
    ipaddress.ip_network("::/128"),            # IPv6 unspecified
]

# ── Internal / loopback ranges (blocked unless scope.allow_internal=True) ─────
_INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),     # shared address space (CGNAT)
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 ULA
]

# Cloud metadata endpoints
_METADATA_HOSTS: Set[str] = {
    "169.254.169.254",         # AWS / GCP / Azure
    "metadata.google.internal",
    "metadata.azure.com",
    "fd00:ec2::254",           # AWS IPv6 metadata
}


@dataclass
class ScopeAllowlist:
    """
    Defines what a scan is allowed to touch.

    allowed_hosts: exact hostnames or wildcards like "*.example.com"
    allowed_ips:   CIDR strings, e.g. "203.0.113.0/24" or single IPs
    allowed_ports: set of int ports, or {"*"} for all ports
    allow_internal: if True, RFC-1918 / loopback ranges are permitted (metadata still blocked)
    """
    allowed_hosts: List[str] = field(default_factory=list)
    allowed_ips: List[str] = field(default_factory=list)
    allowed_ports: Set[int] = field(default_factory=lambda: {80, 443, 8080, 8443})
    allow_internal: bool = False

    # ── derived ───────────────────────────────────────────────
    def __post_init__(self):
        self._allowed_networks = [ipaddress.ip_network(ip, strict=False) for ip in self.allowed_ips]
        self._host_patterns = [re.compile(self._glob_to_regex(h)) for h in self.allowed_hosts]

    @staticmethod
    def _glob_to_regex(pattern: str) -> str:
        escaped = re.escape(pattern)
        return "^" + escaped.replace(r"\*", r"[^.]+") + "$"

    def host_allowed(self, hostname: str) -> bool:
        hostname = hostname.lower().rstrip(".")
        return any(p.match(hostname) for p in self._host_patterns)

    def ip_allowed(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
        except ValueError:
            return False
        return any(addr in net for net in self._allowed_networks)

    def port_allowed(self, port: int) -> bool:
        return "*" in self.allowed_ports or port in self.allowed_ports  # type: ignore[operator]


class ScopeViolation(Exception):
    """Raised when a URL/host/port is outside the declared scope."""


class SSRFBlocked(Exception):
    """Raised when a URL targets an internal/metadata IP (SSRF prevention)."""


def validate_target_ip(ip_str: str, original_url: str, *, allow_internal: bool = False) -> None:
    """Validate an IP address against metadata, link-local, and (unless allowed) internal ranges."""
    if ip_str in _METADATA_HOSTS:
        raise SSRFBlocked(f"Metadata IP {ip_str} blocked (from {original_url!r})")
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return

    # Check IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 or ::ffff:127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    for net in _ALWAYS_BLOCKED_NETWORKS:
        if addr in net:
            raise SSRFBlocked(
                f"URL {original_url!r} resolved to link-local/metadata IP {ip_str} — SSRF blocked."
            )

    if not allow_internal:
        for net in _INTERNAL_NETWORKS:
            if addr in net:
                raise SSRFBlocked(
                    f"URL {original_url!r} resolved to internal IP {ip_str} — SSRF blocked."
                )


def _check_ssrf(ip_str: str, original_url: str) -> None:
    """Backward-compatible wrapper: blocks both always-blocked and internal IPs."""
    validate_target_ip(ip_str, original_url, allow_internal=False)


def resolve_host_ips(hostname: str, port: Optional[int] = None) -> List[str]:
    """Resolve hostname via getaddrinfo returning de-duplicated IP strings in preference order."""
    infos = socket.getaddrinfo(hostname, port or 0, type=socket.SOCK_STREAM)
    seen: List[str] = []
    for info in infos:
        ip = info[4][0]
        if "%" in ip:
            ip = ip.split("%", 1)[0]
        if ip not in seen:
            seen.append(ip)
    return seen


def _reject_obfuscated_host(hostname: str, url: str) -> None:
    """Block alternate/non-canonical IP encodings (decimal, hex 0x7f000001, octal, shorthand 127.1)."""
    if not hostname:
        return
    try:
        ipaddress.ip_address(hostname)
        return
    except ValueError:
        pass
    if hostname.isdigit():
        raise SSRFBlocked(f"Obfuscated decimal IP host {hostname!r} blocked (from {url!r})")
    if hostname.lower().startswith("0x"):
        raise SSRFBlocked(f"Obfuscated hex IP host {hostname!r} blocked (from {url!r})")
    parts = hostname.split(".")
    if parts and all(p.isdigit() or p.lower().startswith("0x") for p in parts):
        raise SSRFBlocked(f"Obfuscated/shorthand IP literal {hostname!r} blocked (from {url!r})")


def enforce_scope(
    url: str,
    scope: ScopeAllowlist,
    *,
    resolve_dns: bool = True,
) -> Optional[str]:
    """
    Validate that *url* is within scope and not an SSRF target.

    Returns the validated resolved IP (pinned IP) when DNS resolution ran,
    or None if no IP was resolved. Raises ScopeViolation or SSRFBlocked on violation.
    """
    if not url or any(ch.isspace() for ch in url) or "\\" in url:
        raise ScopeViolation(f"Malformed URL rejected: {url!r}")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ScopeViolation(f"Unsupported URL scheme rejected: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeViolation("Embedded URL credentials are not permitted in scoped requests.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or (_default_port(parsed.scheme))

    if not hostname:
        raise ScopeViolation(f"Cannot determine hostname from URL: {url!r}")

    _reject_obfuscated_host(hostname, url)

    # 1. Metadata host check (always blocked, even with allow_internal=True)
    if hostname in _METADATA_HOSTS:
        raise SSRFBlocked(f"Metadata endpoint blocked: {hostname}")

    # 2. Resolve to IP(s) for SSRF / RFC-1918 checks & pinning
    resolved_ips: List[str] = []
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        if resolve_dns:
            try:
                resolved_ips = resolve_host_ips(hostname, port)
            except socket.gaierror:
                resolved_ips = []

    # 3. Validate EVERY resolved IP (blocks metadata even when allow_internal=True)
    for ip in resolved_ips:
        validate_target_ip(ip, url, allow_internal=scope.allow_internal)

    # 4. Check if host is in scope (hostname match OR resolved IP match)
    host_ok = scope.host_allowed(hostname)
    ip_ok = any(scope.ip_allowed(ip) for ip in resolved_ips) if resolved_ips else False

    if not host_ok and not ip_ok:
        raise ScopeViolation(
            f"Host {hostname!r} (resolved: {resolved_ips}) is not in the scope allowlist."
        )

    # 5. Port check
    if port is not None and not scope.port_allowed(port):
        raise ScopeViolation(
            f"Port {port} is not in the allowed port set for this scan."
        )

    return resolved_ips[0] if resolved_ips else None


def _default_port(scheme: str) -> Optional[int]:
    return {"http": 80, "https": 443}.get(scheme.lower())
