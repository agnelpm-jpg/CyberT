"""
Phase 5 unit tests — Semgrep/Gitleaks/OSV JSON parsers, secret masking,
live JS fingerprinting, and CVSS/EPSS/KEV enrichment.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.modules.code import CodeModule, mask_secret
from app.services.cve_enrichment import enrich_cves


class TestCodeParsersAndSecretRedaction:
    def test_mask_secret_redacts_value(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        masked = mask_secret(secret)
        assert "EXAMPLE" not in masked
        assert "[REDACTED]" in masked

    def test_parse_gitleaks_json_redacts_secret(self):
        raw = json.dumps([{
            "RuleID": "aws-access-token",
            "Secret": "AKIAIOSFODNN7EXAMPLE",
            "File": "config.py",
            "StartLine": 12,
            "Commit": "abcdef1234567890",
        }])
        findings = CodeModule.parse_gitleaks_json(raw)
        assert len(findings) == 1
        assert findings[0].category == "secret"
        assert "EXAMPLE" not in (findings[0].raw_output or "")
        assert "[REDACTED]" in (findings[0].raw_output or "")

    def test_parse_semgrep_json(self):
        raw = json.dumps({
            "results": [{
                "check_id": "python.lang.security.audit.eval-detected",
                "path": "/tmp/repo/app.py",
                "start": {"line": 42},
                "extra": {
                    "message": "Detected eval()",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-95: Improper Neutralization"]},
                },
            }]
        })
        findings = CodeModule.parse_semgrep_json(raw, Path("/tmp/repo"))
        assert len(findings) == 1
        assert findings[0].file_path == "app.py"
        assert findings[0].line_number == 42
        assert findings[0].cwe_ids == [95]

    def test_parse_osv_json(self):
        raw = json.dumps({
            "results": [{
                "source": {"path": "requirements.txt"},
                "packages": [{
                    "package": {"name": "pyyaml", "version": "5.3.1"},
                    "vulnerabilities": [{
                        "id": "GHSA-8q59-q68h-6hv4",
                        "aliases": ["CVE-2020-14343"],
                        "summary": "Arbitrary code execution in PyYAML",
                    }],
                }],
            }]
        })
        findings = CodeModule.parse_osv_json(raw)
        assert len(findings) == 1
        assert findings[0].cve_ids == ["CVE-2020-14343"]


class TestCVEEnrichment:
    @pytest.mark.asyncio
    async def test_enrich_cves_offline_returns_cvss_epss_kev(self):
        enr = await enrich_cves(["CVE-2021-41773"], online=False)
        assert enr.cvss_score == 7.5
        assert enr.epss_score == 0.97
        assert enr.kev_listed is True
