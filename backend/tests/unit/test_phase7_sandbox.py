"""
Phase 7 unit tests — Hardened Docker sandbox flags, egress proxy isolation,
scope enforcement, and DOM/script analysis.
"""
from __future__ import annotations

import pytest

from app.core.scope import ScopeAllowlist, ScopeViolation
from app.modules.sandbox import SandboxModule
from app.services.sandbox_runner import DetonationResult, SandboxRunner, build_docker_run_args


class TestHardenedDockerArgs:
    def test_docker_args_enforce_isolation_and_proxy_only_egress(self):
        args = build_docker_run_args(
            container_name="cybert-sbx-test123",
            target_url="https://example.com",
            timeout_secs=20,
        )
        assert "--rm" in args
        assert "--read-only" in args
        assert "--cap-drop=ALL" in args
        assert "--security-opt=no-new-privileges:true" in args
        assert "--network" in args
        assert "HTTP_PROXY=http://egress-proxy:3128" in args
        assert "HTTPS_PROXY=http://egress-proxy:3128" in args
        # No host volume mounts
        assert "-v" not in args
        assert "--volume" not in args


class TestSandboxAnalysis:
    def test_analyze_detonation_flags_hidden_iframe_obfuscated_js_and_third_party(self):
        res = DetonationResult(
            url="https://example.com/",
            container_name="cybert-sbx-abc",
            mode="inprocess",
            scripts=[
                {"src": "https://cdn.evil.test/tracker.js", "sha256": "deadbeef" * 8},
                {"src": "https://example.com/app.js", "sha256": "cafebabe" * 8},
            ],
            downloads=["payload.exe"],
            dom_excerpt=(
                "<html><body>"
                "<iframe src='https://x.test' style='display:none'></iframe>"
                "<script>eval(atob('YWxlcnQoMSk='))</script>"
                "</body></html>"
            ),
        )
        findings = SandboxModule.analyze_detonation(res)
        cats = {f.category for f in findings}
        assert "third-party-scripts" in cats
        assert "hidden-iframe" in cats
        assert "obfuscated-js" in cats
        assert "auto-download" in cats

    @pytest.mark.asyncio
    async def test_sandbox_runner_enforces_scope(self):
        runner = SandboxRunner()
        scope = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={443})
        with pytest.raises(ScopeViolation):
            await runner.detonate("https://evil.com/", scope)
