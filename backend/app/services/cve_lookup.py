"""
Service/version -> CVE lookup service (Phase 3).

Provides:
  1. Fast local curated database of high-impact service/version CVEs (works offline).
  2. Optional NVD / CIRCL CVE API enrichment when network is enabled.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional

import structlog

from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist

logger = structlog.get_logger(__name__)


@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    severity: str
    summary: str
    cvss: Optional[float] = None


# Curated high-signal service/version patterns (regex on product+version string)
_KNOWN_VULNS: List[tuple[re.Pattern[str], CVERecord]] = [
    (
        re.compile(r"apache(?:\s+(?:httpd|http\s+server))?[/\s]+2\.4\.(49|50)\b", re.I),
        CVERecord("CVE-2021-41773", "critical", "Apache HTTP Server 2.4.49/2.4.50 path traversal and RCE", 9.8),
    ),
    (
        re.compile(r"openssh[_\s/]+(?:6\.|7\.[0-7](?:\b|p|\D))", re.I),
        CVERecord("CVE-2018-15473", "medium", "OpenSSH <= 7.7 username enumeration vulnerability", 5.3),
    ),
    (
        re.compile(r"openssh[_\s/]+(?:8\.[5-9]|9\.[0-7])(?:\b|p|\D)", re.I),
        CVERecord("CVE-2024-6387", "high", "OpenSSH regreSSHion unauthenticated RCE in glibc-based Linux", 8.1),
    ),
    (
        re.compile(r"vsftpd[/\s]+2\.3\.4\b", re.I),
        CVERecord("CVE-2011-2523", "critical", "vsftpd 2.3.4 smiley-face backdoor command execution", 10.0),
    ),
    (
        re.compile(r"nginx[/\s]+1\.(1[0-9]|20\.0)\b", re.I),
        CVERecord("CVE-2021-23017", "high", "nginx 0.6.18-1.20.0 DNS resolver off-by-one heap write", 7.7),
    ),
    (
        re.compile(r"redis(?:\s+key-value\s+store)?[/\s]+(?:4\.|5\.|6\.0\.)", re.I),
        CVERecord("CVE-2022-0543", "critical", "Redis Lua sandbox escape / outdated branch", 10.0),
    ),
    (
        re.compile(r"mysql(?:\s+server)?[/\s]+5\.[0-7]\.", re.I),
        CVERecord("CVE-2020-2922", "medium", "MySQL Server 5.x legacy/EOL branch with known CVEs", 5.9),
    ),
    (
        re.compile(r"php[/\s]+8\.1\.0-dev\b", re.I),
        CVERecord("CVE-2021-3129", "critical", "PHP 8.1.0-dev user-agentt backdoor RCE", 9.8),
    ),
]


def lookup_cves_local(product: str, version: str = "") -> List[CVERecord]:
    """Match detected service product + version against curated CVE patterns."""
    combined = f"{product} {version}".strip()
    if not combined:
        return []
    matches: List[CVERecord] = []
    seen = set()
    for pattern, rec in _KNOWN_VULNS:
        if pattern.search(combined) and rec.cve_id not in seen:
            matches.append(rec)
            seen.add(rec.cve_id)
    return matches


async def lookup_cves_online(product: str, version: str = "", timeout: float = 5.0) -> List[CVERecord]:
    """Best-effort CVE lookup via NVD 2.0 keyword search (non-blocking fallback)."""
    records = lookup_cves_local(product, version)
    if not product or not version:
        return records
    try:
        nvd_scope = ScopeAllowlist(
            allowed_hosts=["services.nvd.nist.gov"],
            allowed_ports={443},
            allow_internal=False,
        )
        async with ScopeEnforcingClient(nvd_scope, rate_limit_rps=2.0, timeout=timeout, follow_redirects=False) as client:
            resp = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": f"{product} {version}", "resultsPerPage": 5},
            )
            if resp.status_code != 200:
                return records
            data = resp.json()
            seen = {r.cve_id for r in records}
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id or cve_id in seen:
                    continue
                descs = cve.get("descriptions", [])
                summary = next((d["value"] for d in descs if d.get("lang") == "en"), cve_id)
                records.append(CVERecord(cve_id=cve_id, severity="medium", summary=summary[:240]))
                seen.add(cve_id)
    except Exception as exc:
        logger.debug("nvd_lookup_skipped", product=product, version=version, error=str(exc))
    return records
