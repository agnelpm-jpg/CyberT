"""
M2 Ports & Services module.

Wraps nmap (when installed) with a clean async TCP connect + banner-grab
fallback. Enforces scope & port allowlist before touching any host/port.

Checks:
  - Open port discovery + service/version detection
  - Exposed DB & admin service flags (MySQL, Postgres, MongoDB, Redis,
    Elasticsearch, MSSQL, Memcached, Docker API, RDP, VNC, Telnet, FTP)
  - Safe unauthenticated-access presence checks (no data reads: e.g. Redis PING)
  - Version -> CVE lookup
"""
from __future__ import annotations

import asyncio
import re
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional
from urllib.parse import urlparse

import structlog

from app.core.config import settings
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import ScopeAllowlist, enforce_scope, validate_target_ip
from app.modules import register
from app.modules.base import BaseModule, RawFinding
from app.services.cve_lookup import lookup_cves_local, lookup_cves_online

logger = structlog.get_logger(__name__)

# Top common ports including high-risk DB & admin services
TOP_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    1433, 1521, 2375, 2376, 3000, 3306, 3389, 5432, 5672, 5900,
    6379, 8000, 8080, 8081, 8443, 8888, 9000, 9200, 11211, 15672, 27017,
]

EXPOSED_SENSITIVE_PORTS: Dict[int, tuple[str, str, int]] = {
    # port: (service_name, severity, cwe)
    21: ("FTP", "medium", 319),
    23: ("Telnet (cleartext admin)", "high", 319),
    1433: ("Microsoft SQL Server", "high", 284),
    2375: ("Docker Daemon API (unencrypted)", "critical", 306),
    3306: ("MySQL", "high", 284),
    3389: ("RDP", "medium", 284),
    5432: ("PostgreSQL", "high", 284),
    5900: ("VNC", "high", 284),
    6379: ("Redis", "critical", 306),
    9200: ("Elasticsearch", "high", 306),
    11211: ("Memcached", "high", 306),
    27017: ("MongoDB", "critical", 306),
}


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    service: str = "unknown"
    product: str = ""
    version: str = ""
    banner: str = ""


@register("ports")
class PortsModule(BaseModule):
    name = "ports"
    description = "M2 Ports & Services — nmap/TCP scan, service/version detection, exposed DB/admin flags, CVE lookup"

    def can_run(self, mode: str) -> bool:
        return True  # Port discovery & banner/version checks run in passive/active

    def run(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> Iterator[RawFinding]:
        async def _collect() -> List[RawFinding]:
            return [f async for f in self.run_async(target_url, scope, mode, config)]

        return iter(asyncio.run(_collect()))

    async def run_async(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> AsyncIterator[RawFinding]:
        parsed = urlparse(target_url)
        host = (parsed.hostname or "").lower()
        depth = (config or {}).get("depth", "standard")
        online_cve = bool((config or {}).get("online_cve_lookup", False))

        pinned_ip = enforce_scope(target_url, scope) or host
        validate_target_ip(pinned_ip, target_url, allow_internal=scope.allow_internal)

        ports_to_scan = self._select_ports(scope, parsed.port, depth)
        if not ports_to_scan:
            return

        nmap_bin = shutil.which("nmap")
        if nmap_bin:
            results = await self._run_nmap(nmap_bin, pinned_ip, host, ports_to_scan)
        else:
            results = await self._tcp_scan(pinned_ip, ports_to_scan, host_header=host)

        for pr in results:
            service_label = pr.product or pr.service or "unknown"
            ver_label = f" {pr.version}".rstrip() if pr.version else ""

            # 1. Open port finding
            if pr.port in EXPOSED_SENSITIVE_PORTS:
                svc_name, sev, cwe = EXPOSED_SENSITIVE_PORTS[pr.port]
                yield RawFinding(
                    module=self.name,
                    source_tool="nmap" if nmap_bin else "tcp-scanner",
                    title=f"Exposed sensitive service on port {pr.port}/{pr.protocol} ({svc_name})",
                    category="exposed-service",
                    severity=sev,
                    url=f"{parsed.scheme}://{host}:{pr.port}",
                    port=pr.port,
                    cwe_ids=[cwe],
                    owasp_top10="A05:2021",
                    confirmed=True,
                    raw_output=pr.banner or f"{pr.port}/{pr.protocol} open {service_label}{ver_label}",
                    remediation_summary=f"Restrict access to {svc_name} (port {pr.port}) via firewall/VPC security groups; never expose databases or admin daemons directly to untrusted networks.",
                )
            else:
                yield RawFinding(
                    module=self.name,
                    source_tool="nmap" if nmap_bin else "tcp-scanner",
                    title=f"Open port {pr.port}/{pr.protocol} ({service_label}{ver_label})",
                    category="open-port",
                    severity="info",
                    url=f"{parsed.scheme}://{host}:{pr.port}",
                    port=pr.port,
                    cwe_ids=[200],
                    owasp_top10="A05:2021",
                    confirmed=True,
                    raw_output=pr.banner or f"{pr.port}/{pr.protocol} open {service_label}{ver_label}",
                    remediation_summary=f"Verify port {pr.port} is intentionally exposed and close unused services.",
                )

            # 2. Safe unauthenticated access check for Redis / Elasticsearch / Docker
            unauth_finding = await self._safe_unauth_check(pinned_ip, host, pr)
            if unauth_finding is not None:
                yield unauth_finding

            # 3. Version -> CVE lookup
            if pr.product or pr.banner:
                query_text = f"{pr.product} {pr.version} {pr.banner}".strip()
                cves = (
                    await lookup_cves_online(pr.product or pr.banner, pr.version)
                    if online_cve
                    else lookup_cves_local(query_text)
                )
                for cve in cves:
                    yield RawFinding(
                        module=self.name,
                        source_tool="cve-lookup",
                        title=f"{cve.cve_id}: {cve.summary}",
                        category="cve",
                        severity=cve.severity,
                        url=f"{parsed.scheme}://{host}:{pr.port}",
                        port=pr.port,
                        cwe_ids=[1104],
                        cve_ids=[cve.cve_id],
                        owasp_top10="A06:2021",
                        confirmed=False,
                        raw_output=f"Detected: {pr.product} {pr.version} on port {pr.port}",
                        remediation_summary=f"Upgrade {pr.product or 'the service'} to a patched version addressing {cve.cve_id}.",
                    )

    @staticmethod
    def _select_ports(scope: ScopeAllowlist, url_port: Optional[int], depth: str) -> List[int]:
        if "*" in scope.allowed_ports:  # type: ignore[operator]
            base = list(TOP_PORTS)
        else:
            base = sorted({int(p) for p in scope.allowed_ports})
        if url_port and scope.port_allowed(url_port) and url_port not in base:
            base.append(url_port)
        if depth == "quick" and len(base) > 10:
            return base[:10]
        return sorted(base)

    async def _run_nmap(
        self, nmap_bin: str, pinned_ip: str, host: str, ports: List[int]
    ) -> List[PortResult]:
        port_arg = ",".join(str(p) for p in ports)
        try:
            res = await run_isolated_subprocess(
                [nmap_bin, "-sT", "-sV", "--open", "-Pn", "-n", "-p", port_arg, "-oX", "-", pinned_ip],
                timeout=120.0,
                cpu_secs=settings.SUBPROCESS_CPU_SECS,
                memory_mb=settings.SUBPROCESS_MEMORY_MB,
            )
            if res.timed_out or not res.stdout.strip():
                raise RuntimeError(res.stderr or "nmap produced no XML output")
            return self._parse_nmap_xml(res.stdout)
        except Exception as exc:
            logger.warning("nmap_failed_fallback_tcp", host=host, pinned_ip=pinned_ip, error=str(exc))
            return await self._tcp_scan(pinned_ip, ports, host_header=host)

    @staticmethod
    def _parse_nmap_xml(xml_text: str) -> List[PortResult]:
        results: List[PortResult] = []
        if not xml_text.strip():
            return results
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return results

        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_id = int(port_el.attrib.get("portid", 0))
            proto = port_el.attrib.get("protocol", "tcp")
            svc_el = port_el.find("service")
            service = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
            results.append(PortResult(port=port_id, protocol=proto, service=service, product=product, version=version, banner=extrainfo))
        return results

    async def _tcp_scan(
        self, pinned_ip: str, ports: List[int], *, host_header: Optional[str] = None
    ) -> List[PortResult]:
        sem = asyncio.Semaphore(25)
        safe_host = re.sub(r"[\r\n\x00]", "", host_header or pinned_ip or "localhost")

        async def _probe(port: int) -> Optional[PortResult]:
            async with sem:
                try:
                    reader, writer = await asyncio.wait_for(asyncio.open_connection(pinned_ip, port), timeout=1.5)
                except Exception:
                    return None
                banner = ""
                product = ""
                version = ""
                try:
                    # Wait briefly for greeting banner (SSH/FTP/SMTP/MySQL)
                    try:
                        data = await asyncio.wait_for(reader.read(256), timeout=0.4)
                        banner = data.decode("utf-8", errors="ignore").strip()
                    except asyncio.TimeoutError:
                        # Send lightweight HTTP HEAD if no greeting banner
                        writer.write(f"HEAD / HTTP/1.0\r\nHost: {safe_host}\r\n\r\n".encode("ascii", errors="ignore"))
                        await writer.drain()
                        try:
                            data = await asyncio.wait_for(reader.read(512), timeout=0.6)
                            banner = data.decode("utf-8", errors="ignore").strip()
                        except asyncio.TimeoutError:
                            pass
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

                product, version = _parse_banner_product_version(banner)
                return PortResult(
                    port=port,
                    service=_guess_service(port, banner),
                    product=product,
                    version=version,
                    banner=banner[:300],
                )

        probes = await asyncio.gather(*(_probe(p) for p in ports))
        return [p for p in probes if p is not None]

    async def _safe_unauth_check(
        self, pinned_ip: str, host: str, pr: PortResult
    ) -> Optional[RawFinding]:
        """Detection-only unauthenticated access check against pinned IP (no data reads)."""
        if pr.port == 6379:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(pinned_ip, 6379), timeout=2.0)
                writer.write(b"PING\r\n")
                await writer.drain()
                resp = (await asyncio.wait_for(reader.read(64), timeout=1.5)).decode("utf-8", errors="ignore")
                writer.close()
                if "+PONG" in resp:
                    return RawFinding(
                        module=self.name,
                        source_tool="safe-db-check",
                        title="Unauthenticated Redis instance accessible (PING -> +PONG)",
                        category="unauthenticated-db",
                        severity="critical",
                        url=f"tcp://{host}:6379",
                        port=6379,
                        cwe_ids=[306],
                        owasp_top10="A01:2021",
                        confirmed=True,
                        raw_output=resp.strip(),
                        remediation_summary="Enable Redis authentication (requirepass / ACLs), bind to 127.0.0.1, and block port 6379 externally.",
                    )
            except Exception:
                pass
        return None


def _parse_banner_product_version(banner: str) -> tuple[str, str]:
    if not banner:
        return "", ""
    m = re.search(r"Server:\s*([^\r\n/]+)(?:/([^\s\r\n]+))?", banner, re.I)
    if m:
        return m.group(1).strip(), (m.group(2) or "").strip()
    m = re.search(r"(OpenSSH|vsftpd|Redis|Apache|nginx)[_\s/]+([0-9][0-9A-Za-z.\-]+)", banner, re.I)
    if m:
        return m.group(1), m.group(2)
    return "", ""


def _guess_service(port: int, banner: str) -> str:
    if port in EXPOSED_SENSITIVE_PORTS:
        return EXPOSED_SENSITIVE_PORTS[port][0]
    if "HTTP/" in banner:
        return "http"
    if "SSH-" in banner:
        return "ssh"
    return {80: "http", 443: "https", 22: "ssh", 8080: "http-proxy"}.get(port, "tcp")
