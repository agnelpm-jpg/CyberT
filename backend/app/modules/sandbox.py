"""
M6 Sandbox & Network/DOM Inspection module (Phase 7).

Detonates a target URL in an ephemeral hardened sandbox (or scope-enforcing
fallback) and inspects:
  - Redirect chain (cross-domain hops)
  - Third-party script inventory + SHA-256 hashes
  - Hidden iframes
  - Obfuscated JavaScript indicators
  - Auto-downloads
  - HAR / PCAP / screenshot artifact archiving
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, AsyncIterator, Dict, Iterator, List
from urllib.parse import urlparse

from app.core.scope import ScopeAllowlist, enforce_scope
from app.modules import register
from app.modules.base import BaseModule, RawFinding
from app.services.sandbox_runner import DetonationResult, SandboxRunner
from app.services.storage import storage_service

_HIDDEN_IFRAME_RE = re.compile(
    r"""<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0["']?|height\s*=\s*["']?0["']?)[^>]*>""",
    re.I,
)
_OBFUSCATED_JS_RE = re.compile(
    r"(eval\s*\(\s*atob\s*\(|_0x[a-f0-9]{4,}|String\.fromCharCode\s*\([^)]{20,}\)|unescape\s*\()",
    re.I,
)


@register("sandbox")
class SandboxModule(BaseModule):
    name = "sandbox"
    description = "M6 Sandbox & Network Inspection — ephemeral Playwright/HAR/PCAP detonation and DOM/script analysis"

    def can_run(self, mode: str) -> bool:
        return True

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
        enforce_scope(target_url, scope)
        timeout = int((config or {}).get("sandbox_timeout_secs", 25))
        depth = str((config or {}).get("depth", "standard"))
        runner = SandboxRunner()
        res = await runner.detonate(
            target_url,
            scope,
            timeout_secs=timeout,
            allow_docker=(depth == "max"),
        )

        for f in self.analyze_detonation(res):
            yield f

    @classmethod
    def analyze_detonation(cls, res: DetonationResult) -> List[RawFinding]:
        findings: List[RawFinding] = []
        target_host = (urlparse(res.url).hostname or "").lower()

        har_ref = None
        if res.har_json:
            har_ref = storage_service.put_bytes(
                f"sandbox/{res.container_name}/capture.har",
                res.har_json.encode("utf-8"),
                content_type="application/json",
            )

        # 1. Third-party scripts
        third_party = [
            s for s in res.scripts
            if (urlparse(s["src"]).hostname or "").lower() not in ("", target_host)
        ]
        if third_party:
            sample = ", ".join(f"{s['src']} (sha256:{s['sha256'][:12]})" for s in third_party[:5])
            findings.append(
                RawFinding(
                    module="sandbox",
                    source_tool="sandbox-dom",
                    title=f"Third-party scripts loaded ({len(third_party)} external script(s))",
                    category="third-party-scripts",
                    severity="info",
                    url=res.url,
                    cwe_ids=[829],
                    owasp_top10="A08:2021",
                    confirmed=True,
                    raw_output=sample,
                    remediation_summary="Pin third-party scripts with Subresource Integrity (SRI) hashes and restrict script-src in Content-Security-Policy.",
                    extra={"har_ref": har_ref},
                )
            )

        # 2. Hidden iframes
        if _HIDDEN_IFRAME_RE.search(res.dom_excerpt or ""):
            findings.append(
                RawFinding(
                    module="sandbox",
                    source_tool="sandbox-dom",
                    title="Hidden iframe detected in rendered DOM",
                    category="hidden-iframe",
                    severity="medium",
                    url=res.url,
                    cwe_ids=[1021],
                    owasp_top10="A05:2021",
                    confirmed=True,
                    remediation_summary="Remove unauthorized hidden iframes and audit third-party scripts for DOM injection.",
                )
            )

        # 3. Obfuscated JS indicators
        m = _OBFUSCATED_JS_RE.search(res.dom_excerpt or "")
        if m:
            findings.append(
                RawFinding(
                    module="sandbox",
                    source_tool="sandbox-dom",
                    title="Obfuscated JavaScript pattern detected in DOM",
                    category="obfuscated-js",
                    severity="medium",
                    url=res.url,
                    cwe_ids=[95],
                    owasp_top10="A03:2021",
                    confirmed=True,
                    raw_output=f"Matched pattern: {m.group(0)[:120]}",
                    remediation_summary="Audit inline/loaded JavaScript for unauthorized obfuscated payloads or supply-chain compromise.",
                )
            )

        # 4. Unexpected auto-downloads
        if res.downloads:
            findings.append(
                RawFinding(
                    module="sandbox",
                    source_tool="sandbox-browser",
                    title=f"Automatic file download triggered ({', '.join(res.downloads[:3])})",
                    category="auto-download",
                    severity="medium",
                    url=res.url,
                    cwe_ids=[494],
                    owasp_top10="A08:2021",
                    confirmed=True,
                    remediation_summary="Verify that automatic downloads are intentional and served with strict Content-Type and X-Content-Type-Options: nosniff.",
                )
            )

        # 5. Timeout indicator
        if res.timed_out:
            findings.append(
                RawFinding(
                    module="sandbox",
                    source_tool="sandbox-runner",
                    title="Sandbox detonation hit hard timeout and was terminated",
                    category="sandbox-timeout",
                    severity="info",
                    url=res.url,
                    cwe_ids=[400],
                    confirmed=True,
                    remediation_summary="Investigate slow or hanging resources on the target page.",
                )
            )

        return findings
