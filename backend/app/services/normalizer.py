"""
Finding normalizer — converts RawFinding (from modules) to Finding ORM objects.
Applies M7 contextual risk scoring and M8 compliance + remediation mapping.
"""
from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from app.models.finding import Finding
from app.services.compliance import map_compliance
from app.services.remediation import get_remediation
from app.services.scoring import compute_contextual_risk

if TYPE_CHECKING:
    from app.models.scan import Scan
    from app.models.target import Target
    from app.modules.base import RawFinding


def normalize_finding(raw: "RawFinding", scan: "Scan", target: "Target") -> Finding:
    """Convert a RawFinding into a Finding ORM object with M7 scoring & M8 compliance."""
    dedup_key = hashlib.sha256(raw.dedup_key.encode()).hexdigest()[:64]

    comp = map_compliance(raw.category, raw.cwe_ids)
    rem_entry = get_remediation(raw.category)
    rem_summary = raw.remediation_summary or rem_entry.get("summary")  # type: ignore[assignment]
    rem_refs = list(raw.remediation_references or rem_entry.get("references", []))  # type: ignore[arg-type]

    risk = compute_contextual_risk(
        severity=raw.severity.lower(),
        confirmed=raw.confirmed,
        allow_internal=bool(getattr(target, "allow_internal", False)),
        asset_criticality=target.asset_criticality or 3,
        module=raw.module,
    )

    return Finding(
        scan_id=scan.id,
        target_id=target.id,
        module=raw.module,
        source_tool=raw.source_tool,
        title=raw.title,
        category=raw.category,
        severity_raw=raw.severity.lower(),
        cwe_ids=raw.cwe_ids,
        cve_ids=raw.cve_ids,
        owasp_top10=raw.owasp_top10 or comp.owasp_top10,
        nist_controls=comp.nist_controls,
        asvs_refs=comp.asvs_refs,
        url=raw.url,
        param=raw.param,
        file_path=raw.file_path,
        line_number=raw.line_number,
        port=raw.port,
        confirmed=raw.confirmed,
        exploitability_score=risk.exploitability_score,
        exposure_score=risk.exposure_score,
        risk_score=risk.risk_score,
        asset_criticality=target.asset_criticality,
        remediation_summary=rem_summary,
        remediation_references=rem_refs,
        raw_output=raw.raw_output,
        dedup_key=dedup_key,
    )


def apply_cve_risk_rescore(finding: Finding, target: "Target") -> None:
    """Recompute M7 contextual risk score after CVSS/EPSS/KEV enrichment."""
    risk = compute_contextual_risk(
        severity=finding.severity_raw,
        confirmed=finding.confirmed,
        cvss_score=finding.cvss_score,
        epss_score=finding.epss_score,
        kev_listed=finding.kev_listed,
        allow_internal=bool(getattr(target, "allow_internal", False)),
        asset_criticality=target.asset_criticality or 3,
        module=finding.module,
    )
    finding.exploitability_score = risk.exploitability_score
    finding.exposure_score = risk.exposure_score
    finding.risk_score = risk.risk_score


def build_evidence(raw: "RawFinding", finding_id) -> "Evidence | None":
    """Build a redacted Evidence row if the RawFinding carries request/response data."""
    ev_data = (raw.extra or {}).get("evidence")
    if not ev_data:
        return None
    from app.models.finding import Evidence
    from app.services.dedup import redact_secrets

    return Evidence(
        finding_id=finding_id,
        evidence_type="request_response",
        request_data=redact_secrets(ev_data.get("request_data", "")),
        response_excerpt=redact_secrets(ev_data.get("response_excerpt", "")),
        redacted=True,
    )
