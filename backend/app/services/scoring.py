"""
M7 Contextual Risk Scoring (Phase 8).

Implements:
  risk = base_severity(CVSS/rule)
       x confirmation (confirmed runtime > unconfirmed)
       x exploitability (EPSS, KEV, network reachable)
       x exposure (internet-facing vs internal)
       x asset_criticality (1-5)
Normalized to [0.0, 10.0].
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

_SEVERITY_BASE = {
    "critical": 9.0,
    "high": 7.2,
    "medium": 5.0,
    "low": 2.8,
    "info": 1.0,
}


@dataclass(frozen=True)
class RiskBreakdown:
    exploitability_score: float
    exposure_score: float
    risk_score: float


def compute_contextual_risk(
    *,
    severity: str,
    confirmed: bool,
    cvss_score: Optional[float] = None,
    epss_score: Optional[float] = None,
    kev_listed: bool = False,
    allow_internal: bool = False,
    asset_criticality: int = 3,
    module: str = "",
) -> RiskBreakdown:
    """Compute M7 contextual risk score in [0.0, 10.0]."""
    base = float(cvss_score) if cvss_score is not None else _SEVERITY_BASE.get(severity.lower(), 1.0)

    # Confirmation multiplier
    conf_mult = 1.15 if confirmed else 0.75

    # Exploitability multiplier (EPSS + KEV)
    expl = 1.0
    if kev_listed:
        expl += 0.35
    if epss_score is not None:
        expl += min(0.25, float(epss_score) * 0.25)

    # Exposure multiplier (internet-facing > internal)
    exposure = 0.85 if allow_internal else 1.15

    # Asset criticality (1-5, baseline 3 -> 1.0)
    crit_clamped = max(1, min(5, int(asset_criticality or 3)))
    crit_mult = 0.7 + (crit_clamped - 1) * 0.15  # 1->0.7, 3->1.0, 5->1.3

    raw = base * conf_mult * expl * exposure * crit_mult

    # Suppress/low-rank unconfirmed low/info findings
    if not confirmed and severity.lower() in ("low", "info"):
        raw *= 0.6

    return RiskBreakdown(
        exploitability_score=round(expl, 2),
        exposure_score=round(exposure, 2),
        risk_score=round(min(10.0, max(0.1, raw)), 2),
    )
