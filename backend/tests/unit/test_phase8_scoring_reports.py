"""
Phase 8 unit tests — M7 contextual risk scoring, M8 compliance mapping,
remediation library, PDF & SARIF v2.1.0 generation.
"""
from __future__ import annotations

from app.services.compliance import map_compliance
from app.services.remediation import get_remediation
from app.services.reporter import render_pdf_report, render_sarif_report
from app.services.scoring import compute_contextual_risk


class TestContextualScoringM7:
    def test_kev_and_confirmed_internet_facing_scores_higher_than_unconfirmed_internal(self):
        high = compute_contextual_risk(
            severity="high",
            confirmed=True,
            cvss_score=7.5,
            epss_score=0.97,
            kev_listed=True,
            allow_internal=False,
            asset_criticality=5,
        )
        low = compute_contextual_risk(
            severity="high",
            confirmed=False,
            allow_internal=True,
            asset_criticality=1,
        )
        assert high.risk_score > low.risk_score
        assert high.risk_score <= 10.0


class TestComplianceAndRemediationM8:
    def test_compliance_maps_sqli_to_owasp_asvs_nist(self):
        m = map_compliance("sqli", [89])
        assert m.owasp_top10 == "A03:2021"
        assert "V5.3.4" in m.asvs_refs
        assert "SI-10" in m.nist_controls

    def test_remediation_library_has_multi_stack_snippets(self):
        rem = get_remediation("sqli")
        assert "python" in rem["snippets"]
        assert "node" in rem["snippets"]
        assert "php" in rem["snippets"]


class TestSarifAndPdfExports:
    def test_sarif_v2_1_0_structure(self):
        sarif = render_sarif_report(
            target_url="https://example.com",
            findings=[{
                "category": "xss",
                "severity_raw": "high",
                "title": "Reflected XSS",
                "url": "https://example.com/search",
                "remediation_summary": "Encode output",
                "owasp_top10": "A03:2021",
            }],
        )
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"][0]["level"] == "error"

    def test_pdf_report_generates_valid_pdf_header(self):
        pdf = render_pdf_report(
            target_name="Demo",
            target_url="https://example.com",
            scan_id="scan-1",
            mode="passive",
            depth="standard",
            findings=[{"severity_raw": "high", "title": "Test Finding"}],
        )
        assert pdf.startswith(b"%PDF-")
        assert b"%%EOF" in pdf
