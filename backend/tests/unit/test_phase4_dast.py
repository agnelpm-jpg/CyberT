"""
Phase 4 unit tests — ZAP alert normalization, Nuclei JSONL normalization,
secret redaction, deduplication, and scope filtering.
"""
from __future__ import annotations

import json

from app.core.scope import ScopeAllowlist
from app.modules.base import RawFinding
from app.modules.dast import DastModule
from app.services.dedup import deduplicate_raw_findings, redact_secrets


class TestZapAndNucleiParsing:
    def test_parse_zap_alerts_filters_out_of_scope_and_redacts(self):
        scope = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={443})
        alerts = [
            {
                "alert": "Cross Site Scripting (Reflected)",
                "riskcode": "3",
                "cweid": "79",
                "url": "https://example.com/search?q=1",
                "param": "q",
                "evidence": "Authorization: Bearer supersecret123 <script>",
                "solution": "Encode output",
            },
            {
                "alert": "Out of Scope Alert",
                "riskcode": "3",
                "cweid": "79",
                "url": "https://evil.com/bad",
                "param": "x",
            },
        ]
        findings = DastModule.parse_zap_alerts(alerts, scope)
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert findings[0].cwe_ids == [79]
        assert "supersecret123" not in (findings[0].raw_output or "")
        assert "[REDACTED]" in (findings[0].raw_output or "")

    def test_parse_nuclei_jsonl_normalizes_and_enforces_scope(self):
        scope = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={443})
        lines = "\n".join([
            json.dumps({
                "template-id": "exposed-env",
                "matched-at": "https://example.com/.env",
                "info": {
                    "name": "Exposed .env file",
                    "severity": "high",
                    "classification": {"cwe-id": ["CWE-200"], "cve-id": []},
                },
                "request": "GET /.env HTTP/1.1\r\nCookie: session=abc12345",
                "response": "DB_PASSWORD=topsecret",
            }),
            json.dumps({
                "template-id": "off-scope",
                "matched-at": "https://other.org/",
                "info": {"name": "Ignore", "severity": "low"},
            }),
        ])
        findings = DastModule.parse_nuclei_jsonl(lines, scope)
        assert len(findings) == 1
        assert findings[0].cwe_ids == [200]
        ev = findings[0].extra["evidence"]
        assert "abc12345" not in ev["request_data"]
        assert "[REDACTED]" in ev["request_data"]


class TestDedupAndRedaction:
    def test_dedup_keeps_higher_severity_and_confirmed(self):
        f1 = RawFinding(module="dast", title="XSS", category="xss", severity="medium", url="https://example.com/a", param="q", confirmed=False)
        f2 = RawFinding(module="dast", title="XSS", category="xss", severity="high", url="https://example.com/a", param="q", confirmed=True)
        deduped = deduplicate_raw_findings([f1, f2])
        assert len(deduped) == 1
        assert deduped[0].severity == "high"
        assert deduped[0].confirmed is True

    def test_redact_secrets_masks_bearer_and_json_tokens(self):
        raw = 'Authorization: Bearer my-secret-jwt\n{"api_key": "sk_live_123456"}'
        cleaned = redact_secrets(raw)
        assert "my-secret-jwt" not in cleaned
        assert "sk_live_123456" not in cleaned
        assert "[REDACTED]" in cleaned
