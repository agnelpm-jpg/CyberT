"""
CVE enrichment service — CVSS, EPSS (FIRST.org), and CISA KEV (Phase 5).

Enriches Findings that carry `cve_ids` with:
  - cvss_score (float)
  - epss_score (float, 0.0 - 1.0)
  - kev_listed (bool)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Set

import structlog

from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist

logger = structlog.get_logger(__name__)

# Curated offline subset of high-profile CISA KEV CVEs + baseline CVSS/EPSS
_OFFLINE_CVE_META: Dict[str, tuple[float, float, bool]] = {
    # cve_id: (cvss_score, epss_score, kev_listed)
    "CVE-2021-41773": (7.5, 0.97, True),
    "CVE-2021-44228": (10.0, 0.98, True),
    "CVE-2024-6387": (8.1, 0.72, True),
    "CVE-2022-0543": (10.0, 0.96, True),
    "CVE-2021-23017": (7.7, 0.55, True),
    "CVE-2021-3129": (9.8, 0.95, True),
    "CVE-2011-2523": (10.0, 0.85, False),
    "CVE-2020-11022": (6.1, 0.25, False),   # jQuery < 3.5.0 XSS
    "CVE-2020-8203": (7.4, 0.35, False),    # lodash < 4.17.19 prototype pollution
}


@dataclass(frozen=True)
class CVEEnrichment:
    cvss_score: Optional[float] = None
    epss_score: Optional[float] = None
    kev_listed: bool = False


async def enrich_cves(cve_ids: Iterable[str], *, online: bool = False) -> CVEEnrichment:
    """
    Return aggregate enrichment (max CVSS, max EPSS, any KEV) for a list of CVEs.
    Uses offline metadata first and optionally queries FIRST.org EPSS + CISA KEV.
    """
    cves = [c.upper().strip() for c in cve_ids if c]
    if not cves:
        return CVEEnrichment()

    max_cvss: Optional[float] = None
    max_epss: Optional[float] = None
    kev = False

    for cve in cves:
        if cve in _OFFLINE_CVE_META:
            cvss, epss, is_kev = _OFFLINE_CVE_META[cve]
            max_cvss = max(max_cvss, cvss) if max_cvss is not None else cvss
            max_epss = max(max_epss, epss) if max_epss is not None else epss
            kev = kev or is_kev

    if online:
        try:
            epss_map = await _fetch_epss(cves)
            for cve, score in epss_map.items():
                max_epss = max(max_epss, score) if max_epss is not None else score
        except Exception as exc:
            logger.debug("epss_fetch_skipped", error=str(exc))

        try:
            kev_set = await _fetch_cisa_kev()
            if any(c in kev_set for c in cves):
                kev = True
        except Exception as exc:
            logger.debug("kev_fetch_skipped", error=str(exc))

    return CVEEnrichment(cvss_score=max_cvss, epss_score=max_epss, kev_listed=kev)


async def _fetch_epss(cves: list[str]) -> Dict[str, float]:
    scope = ScopeAllowlist(allowed_hosts=["api.first.org"], allowed_ports={443}, allow_internal=False)
    async with ScopeEnforcingClient(scope, rate_limit_rps=5.0, timeout=5.0, follow_redirects=False) as client:
        resp = await client.get(
            "https://api.first.org/data/v1/epss",
            params={"cve": ",".join(cves[:20])},
        )
        if resp.status_code != 200:
            return {}
        return {
            item["cve"].upper(): float(item["epss"])
            for item in resp.json().get("data", [])
            if "cve" in item and "epss" in item
        }


async def _fetch_cisa_kev() -> Set[str]:
    scope = ScopeAllowlist(allowed_hosts=["www.cisa.gov"], allowed_ports={443}, allow_internal=False)
    async with ScopeEnforcingClient(scope, rate_limit_rps=2.0, timeout=8.0, follow_redirects=False) as client:
        resp = await client.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        if resp.status_code != 200:
            return set()
        return {
            v["cveID"].upper()
            for v in resp.json().get("vulnerabilities", [])
            if "cveID" in v
        }
