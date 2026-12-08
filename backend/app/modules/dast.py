"""
M3 Crawl + DAST module (Phase 4).

Integrates:
  1. OWASP ZAP headless daemon (spider + AJAX spider + optional auth context + active scan)
  2. Nuclei templates (passive tags in passive mode; full DAST tags in active mode)
  3. Scope-enforcing lightweight crawler + detection-only differential active checks
     when ZAP is offline (ensuring every crawl link and probe goes through
     ScopeEnforcingClient / enforce_scope).

Non-destructive guardrail:
  - Active checks only run when `mode == "active"`.
  - Probes use benign error/reflection/boolean markers only (no data extraction,
    no writes, no DoS load).
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
from collections import deque
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx
import structlog

from app.core.config import settings
from app.core.egress_proxy import LoopbackEgressProxy
from app.core.http_client import ScopeEnforcingClient
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope, validate_target_ip
from app.modules import register
from app.modules.base import BaseModule, RawFinding
from app.services.dedup import redact_secrets

logger = structlog.get_logger(__name__)

_ZAP_RISK_MAP = {
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "info",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
    "info": "info",
}

_XSS_MARKER = "cybert7x9probe"
_SQLI_ERR_PATTERNS = re.compile(
    r"(SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|SQLite/JDBCDriver|SQLite\.Exception|Unclosed quotation mark|syntax error at or near)",
    re.I,
)
_PATH_TRAV_PATTERNS = re.compile(r"(root:x:0:0:|\[extensions\]|\[fonts\])", re.I)


@register("dast")
class DastModule(BaseModule):
    name = "dast"
    description = "M3 Crawl & DAST — OWASP ZAP headless, Nuclei templates, scope-enforcing crawler, detection-only active probes"

    def can_run(self, mode: str) -> bool:
        return True  # Passive crawl+templates in passive mode; full active probes in active mode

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
        cfg = config or {}
        rps = float(cfg.get("rate_limit_rps", settings.DEFAULT_RATE_LIMIT_RPS))
        depth = cfg.get("depth", "standard")
        max_pages = 15 if depth == "quick" else (40 if depth == "standard" else (80 if depth == "deep" else 120))
        auth_headers: Dict[str, str] = dict(cfg.get("auth_headers") or {})

        enforce_scope(target_url, scope)

        # 0. Sensitive exposed paths / files (standard, deep, max)
        if depth in ("standard", "deep", "max"):
            async for f in self._check_sensitive_paths(
                target_url, scope, rps=rps, auth_headers=auth_headers
            ):
                yield f

        # 1. OWASP ZAP headless integration (if enabled & reachable)
        zap_ran = False
        if settings.ZAP_ENABLED:
            zap_findings, zap_ran = await self._run_zap(
                target_url, scope, mode, auth_headers, cfg
            )
            for f in zap_findings:
                yield f

        # 2. Scope-enforcing lightweight crawler (+ detection-only active probes in active mode)
        if not zap_ran or cfg.get("always_crawl", True):
            async for f in self._crawl_and_probe(
                target_url, scope, mode, rps=rps, max_pages=max_pages, auth_headers=auth_headers
            ):
                yield f

        # 3. Nuclei template runner (if binary installed and enabled)
        if settings.NUCLEI_ENABLED and shutil.which("nuclei"):
            async for f in self._run_nuclei(target_url, scope, mode, rps):
                yield f

    # ── OWASP ZAP integration ─────────────────────────────────────────────────

    async def _run_zap(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        auth_headers: Dict[str, str],
        cfg: Dict[str, Any],
    ) -> Tuple[List[RawFinding], bool]:
        base = settings.ZAP_API_URL.rstrip("/")
        parsed_zap = urlparse(base)
        if parsed_zap.scheme not in ("http", "https") or not parsed_zap.hostname:
            logger.warning("invalid_zap_api_url", url=base)
            return [], False
        validate_target_ip(parsed_zap.hostname, base, allow_internal=True)
        params_common = {"apikey": settings.ZAP_API_KEY} if settings.ZAP_API_KEY else {}
        try:
            async with httpx.AsyncClient(timeout=5.0, trust_env=False, follow_redirects=False) as zap:
                ver = await zap.get(f"{base}/JSON/core/view/version/", params=params_common)
                if ver.status_code != 200:
                    return [], False

                # Configure auth context / replacer headers if provided
                for hdr_name, hdr_val in auth_headers.items():
                    await zap.get(
                        f"{base}/JSON/replacer/action/addRule/",
                        params={
                            **params_common,
                            "description": f"auth-{hdr_name}",
                            "enabled": "true",
                            "matchType": "REQ_HEADER",
                            "matchRegex": "false",
                            "matchString": hdr_name,
                            "replacement": hdr_val,
                        },
                    )

                # Spider
                sp = await zap.get(
                    f"{base}/JSON/spider/action/scan/",
                    params={**params_common, "url": target_url, "maxChildren": "50"},
                )
                scan_id = sp.json().get("scan")
                if scan_id is not None:
                    await self._poll_zap(zap, f"{base}/JSON/spider/view/status/", scan_id, params_common, timeout=60)

                # AJAX spider (optional)
                if cfg.get("zap_ajax_spider", True):
                    await zap.get(
                        f"{base}/JSON/ajaxSpider/action/scan/",
                        params={**params_common, "url": target_url},
                    )
                    await asyncio.sleep(2.0)

                # Active scan ONLY when mode == "active"
                if mode == "active":
                    ascan = await zap.get(
                        f"{base}/JSON/ascan/action/scan/",
                        params={**params_common, "url": target_url, "recurse": "true"},
                    )
                    ascan_id = ascan.json().get("scan")
                    if ascan_id is not None:
                        await self._poll_zap(zap, f"{base}/JSON/ascan/view/status/", ascan_id, params_common, timeout=180)

                alerts_resp = await zap.get(
                    f"{base}/JSON/core/view/alerts/",
                    params={**params_common, "baseurl": target_url},
                )
                alerts = alerts_resp.json().get("alerts", [])
                return self.parse_zap_alerts(alerts, scope), True
        except Exception as exc:
            logger.debug("zap_unavailable_using_builtin_crawler", error=str(exc))
            return [], False

    @staticmethod
    async def _poll_zap(zap: httpx.AsyncClient, url: str, scan_id: str, params_common: dict, timeout: int = 60) -> None:
        elapsed = 0.0
        while elapsed < timeout:
            r = await zap.get(url, params={**params_common, "scanId": scan_id})
            status = int(r.json().get("status", "100"))
            if status >= 100:
                return
            await asyncio.sleep(1.5)
            elapsed += 1.5

    @classmethod
    def parse_zap_alerts(cls, alerts: List[Dict[str, Any]], scope: ScopeAllowlist) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for a in alerts:
            alert_url = a.get("url", "")
            if alert_url:
                try:
                    enforce_scope(alert_url, scope)
                except (ScopeViolation, SSRFBlocked):
                    continue
            risk_code = str(a.get("riskcode", a.get("risk", "0"))).lower().split()[0]
            sev = _ZAP_RISK_MAP.get(risk_code, "info")
            cwe_id = int(a["cweid"]) if str(a.get("cweid", "")).isdigit() and int(a["cweid"]) > 0 else None
            title = a.get("alert") or a.get("name") or "ZAP Alert"
            category = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "dast-alert"
            evidence_excerpt = redact_secrets(str(a.get("evidence", "") or ""))
            findings.append(
                RawFinding(
                    module="dast",
                    source_tool="zap",
                    title=title,
                    category=category,
                    severity=sev,
                    url=alert_url,
                    param=a.get("param") or None,
                    cwe_ids=[cwe_id] if cwe_id else [],
                    owasp_top10="A03:2021" if sev in ("high", "critical") else "A05:2021",
                    confirmed=bool(a.get("evidence")),
                    raw_output=evidence_excerpt[:600] if evidence_excerpt else None,
                    remediation_summary=a.get("solution") or "Review and remediate the reported DAST finding.",
                    extra={
                        "evidence": {
                            "request_data": redact_secrets(f"GET {alert_url}"),
                            "response_excerpt": evidence_excerpt[:1000],
                        }
                    },
                )
            )
        return findings

    # ── Nuclei integration ────────────────────────────────────────────────────

    async def _run_nuclei(
        self, target_url: str, scope: ScopeAllowlist, mode: str, rps: float
    ) -> AsyncIterator[RawFinding]:
        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin:
            return
        cmd = [nuclei_bin, "-u", target_url, "-jsonl", "-silent", "-duc", "-ni", "-rl", str(max(1, int(rps)))]
        if mode != "active":
            # Passive mode: restrict to non-intrusive misconfig/tech/exposure templates
            cmd.extend(["-tags", "tech,misconfig,exposure,headers,ssl"])

        try:
            async with LoopbackEgressProxy(scope) as proxy_url:
                res = await run_isolated_subprocess(
                    [*cmd, "-proxy", proxy_url],
                    timeout=120.0,
                    cpu_secs=settings.SUBPROCESS_CPU_SECS,
                    memory_mb=settings.SUBPROCESS_MEMORY_MB,
                )
            for f in self.parse_nuclei_jsonl(res.stdout, scope):
                yield f
        except Exception as exc:
            logger.warning("nuclei_execution_failed", error=str(exc))

    @classmethod
    def parse_nuclei_jsonl(cls, output: str, scope: ScopeAllowlist) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            matched_at = item.get("matched-at") or item.get("host") or ""
            if matched_at:
                try:
                    enforce_scope(matched_at, scope)
                except (ScopeViolation, SSRFBlocked):
                    continue

            info = item.get("info", {})
            sev = str(info.get("severity", "info")).lower()
            if sev not in ("critical", "high", "medium", "low", "info"):
                sev = "info"
            classification = info.get("classification", {})
            cwe_raw = classification.get("cwe-id", []) or []
            cwe_ids = [int(str(c).upper().replace("CWE-", "")) for c in cwe_raw if str(c).upper().replace("CWE-", "").isdigit()]
            cve_ids = classification.get("cve-id", []) or []
            req_data = redact_secrets(str(item.get("request", "") or ""))
            resp_data = redact_secrets(str(item.get("response", "") or ""))

            findings.append(
                RawFinding(
                    module="dast",
                    source_tool="nuclei",
                    title=info.get("name") or item.get("template-id", "Nuclei finding"),
                    category=item.get("template-id", "nuclei-template"),
                    severity=sev,
                    url=matched_at,
                    cwe_ids=cwe_ids,
                    cve_ids=cve_ids,
                    owasp_top10="A05:2021",
                    confirmed=True,
                    raw_output=resp_data[:600] if resp_data else None,
                    remediation_summary=info.get("remediation") or "Apply the vendor patch or harden the misconfiguration.",
                    extra={
                        "evidence": {
                            "request_data": req_data[:1000],
                            "response_excerpt": resp_data[:1000],
                        }
                    },
                )
            )
        return findings

    # ── Sensitive exposure path checks + Scope-enforcing BFS crawler ──────────

    async def _check_sensitive_paths(
        self,
        start_url: str,
        scope: ScopeAllowlist,
        *,
        rps: float,
        auth_headers: Dict[str, str],
    ) -> AsyncIterator[RawFinding]:
        """Check high-signal sensitive files/endpoints without triggering SPA 200 fallbacks."""
        parsed = urlparse(start_url)
        root_base = f"{parsed.scheme}://{parsed.netloc}"
        checks = (
            (
                "/.git/HEAD",
                "Exposed Git repository metadata (/.git/HEAD)",
                "exposed-git",
                "critical",
                200,
                "A01:2021",
                False,
                re.compile(r"^(?:ref:\s*refs/|[0-9a-f]{40}\s*$)", re.M),
                "Block access to '.git' directories at the web server / reverse proxy immediately.",
            ),
            (
                "/.env",
                "Exposed environment configuration file (/.env)",
                "exposed-env",
                "critical",
                200,
                "A05:2021",
                False,
                re.compile(r"^[A-Z0-9_]*(?:APP_KEY|SECRET|PASSWORD|TOKEN|DATABASE_URL|AWS_ACCESS)[A-Z0-9_]*\s*=\s*\S+", re.M),
                "Remove '.env' from web roots, deny dotfile access, and rotate all exposed secrets.",
            ),
            (
                "/phpinfo.php",
                "Exposed PHP diagnostics page (/phpinfo.php)",
                "exposed-debug-page",
                "high",
                200,
                "A05:2021",
                True,
                re.compile(r"phpinfo\(\).*PHP Version", re.I | re.S),
                "Remove phpinfo() diagnostic scripts from production web servers.",
            ),
            (
                "/openapi.json",
                "Public OpenAPI specification endpoint exposed (/openapi.json)",
                "exposed-api-spec",
                "info",
                200,
                "A05:2021",
                False,
                re.compile(r'"(?:openapi|swagger)"\s*:', re.I),
                "Restrict API documentation schemas to authenticated or internal developer networks if non-public.",
            ),
            (
                "/swagger.json",
                "Public Swagger API specification exposed (/swagger.json)",
                "exposed-api-spec",
                "info",
                200,
                "A05:2021",
                False,
                re.compile(r'"(?:openapi|swagger)"\s*:', re.I),
                "Restrict Swagger schema endpoints to authorized networks if internal.",
            ),
        )
        async with ScopeEnforcingClient(scope, rate_limit_rps=rps, headers=auth_headers) as client:
            for path, title, cat, sev, cwe, owasp, allow_html, pattern, rem in checks:
                probe_url = urljoin(root_base, path)
                try:
                    enforce_scope(probe_url, scope)
                    resp = await client.get(probe_url)
                except Exception:
                    continue
                if resp.status_code != 200:
                    continue
                ct = resp.headers.get("content-type", "").lower()
                if not allow_html and "text/html" in ct:
                    continue
                body = (resp.text or "")[:16384]
                if pattern.search(body):
                    yield RawFinding(
                        module=self.name,
                        source_tool="dast-path-check",
                        title=title,
                        category=cat,
                        severity=sev,
                        url=probe_url,
                        cwe_ids=[cwe],
                        owasp_top10=owasp,
                        confirmed=True,
                        raw_output=redact_secrets(body[:300]),
                        remediation_summary=rem,
                    )

    async def _crawl_and_probe(
        self,
        start_url: str,
        scope: ScopeAllowlist,
        mode: str,
        *,
        rps: float,
        max_pages: int,
        auth_headers: Dict[str, str],
    ) -> AsyncIterator[RawFinding]:
        visited: Set[str] = set()
        queue: deque[str] = deque([start_url])
        discovered_params: List[Tuple[str, str, str]] = []  # (url, param_name, method)

        async with ScopeEnforcingClient(scope, rate_limit_rps=rps, headers=auth_headers) as client:
            while queue and len(visited) < max_pages:
                url = queue.popleft()
                if url in visited:
                    continue
                try:
                    enforce_scope(url, scope)
                    resp = await client.get(url)
                except (ScopeViolation, SSRFBlocked):
                    continue
                except Exception:
                    continue

                visited.add(url)

                # Extract query params for active differential checks
                parsed = urlparse(url)
                for p in parse_qs(parsed.query):
                    discovered_params.append((url, p, "GET"))

                # Passive checks on crawled HTML (forms without CSRF, sensitive comments)
                body = resp.text or ""
                if re.search(r"<form\b[^>]*method\s*=\s*['\"]?post['\"]?", body, re.I):
                    if not re.search(r"csrf|xsrf|_token", body, re.I):
                        yield RawFinding(
                            module=self.name,
                            source_tool="crawler",
                            title="POST form missing apparent anti-CSRF token",
                            category="csrf",
                            severity="medium",
                            url=url,
                            cwe_ids=[352],
                            owasp_top10="A01:2021",
                            confirmed=False,
                            remediation_summary="Include an unpredictable anti-CSRF token in all state-changing POST forms and validate it server-side.",
                        )

                # Enqueue in-scope links
                for link in re.findall(r"""(?:href|action)\s*=\s*["']([^"'#]+)["']""", body, re.I):
                    abs_url = urljoin(url, link)
                    if abs_url not in visited and urlparse(abs_url).scheme in ("http", "https"):
                        try:
                            enforce_scope(abs_url, scope)
                            queue.append(abs_url)
                        except (ScopeViolation, SSRFBlocked):
                            continue

                # Also extract form input names + HTTP method for active probing (scope-verified)
                for form_match in re.finditer(r"""<form\b([^>]*)>(.*?)</form>""", body, re.I | re.S):
                    attrs = form_match.group(1) or ""
                    inner = form_match.group(2) or ""
                    act_m = re.search(r"""action\s*=\s*["']([^"']*)["']""", attrs, re.I)
                    meth_m = re.search(r"""method\s*=\s*["']?([a-z]+)["']?""", attrs, re.I)
                    form_method = (meth_m.group(1) if meth_m else "GET").upper()
                    if form_method not in ("GET", "POST"):
                        form_method = "GET"
                    form_url = urljoin(url, act_m.group(1) if act_m and act_m.group(1) else url)
                    try:
                        enforce_scope(form_url, scope)
                    except (ScopeViolation, SSRFBlocked):
                        continue
                    for inp in re.findall(r"""name\s*=\s*["']([^"']+)["']""", inner, re.I):
                        discovered_params.append((form_url, inp, form_method))

            # Active detection-only probes (ONLY in active mode)
            if mode == "active":
                seen_probes: Set[Tuple[str, str, str]] = set()
                for target, param, req_method in discovered_params:
                    if (target, param, req_method) in seen_probes:
                        continue
                    seen_probes.add((target, param, req_method))
                    async for f in self._run_safe_active_probes(client, target, param, method=req_method):
                        yield f

    async def _run_safe_active_probes(
        self, client: ScopeEnforcingClient, url: str, param: str, *, method: str = "GET"
    ) -> AsyncIterator[RawFinding]:
        """Detection-only differential probes: reflected XSS marker, SQL error trigger, path traversal marker."""
        async def _send_probe(val: str) -> tuple[httpx.Response, str]:
            if method == "POST":
                return await client.post(url, data={param: val}), f"POST {url} ({param}={val})"
            target_u = _with_param(url, param, val)
            return await client.get(target_u), f"GET {target_u}"

        # 1. Reflected XSS benign marker
        try:
            resp, req_label = await _send_probe(_XSS_MARKER)
            if _XSS_MARKER in (resp.text or "") and "text/html" in resp.headers.get("content-type", "").lower():
                yield RawFinding(
                    module=self.name,
                    source_tool="dast-probe",
                    title=f"Reflected input / potential XSS in parameter '{param}'",
                    category="xss",
                    severity="high",
                    url=url,
                    param=param,
                    cwe_ids=[79],
                    owasp_top10="A03:2021",
                    confirmed=True,
                    raw_output=f"Marker '{_XSS_MARKER}' reflected unencoded in HTML response ({method})",
                    remediation_summary="Contextually encode all user-supplied input before rendering in HTML and enforce a strict Content-Security-Policy.",
                    extra={
                        "evidence": {
                            "request_data": redact_secrets(req_label),
                            "response_excerpt": redact_secrets((resp.text or "")[:600]),
                        }
                    },
                )
        except Exception:
            pass

        # 2. Error-based SQLi differential probe (single quote only — no data extraction)
        try:
            resp, req_label = await _send_probe("1'")
            m = _SQLI_ERR_PATTERNS.search(resp.text or "")
            if m:
                yield RawFinding(
                    module=self.name,
                    source_tool="dast-probe",
                    title=f"SQL error-based injection indicator in parameter '{param}'",
                    category="sqli",
                    severity="critical",
                    url=url,
                    param=param,
                    cwe_ids=[89],
                    owasp_top10="A03:2021",
                    confirmed=True,
                    raw_output=f"Database error signature matched: {m.group(0)}",
                    remediation_summary="Use parameterized queries / prepared statements for all database access.",
                    extra={
                        "evidence": {
                            "request_data": redact_secrets(req_label),
                            "response_excerpt": redact_secrets((resp.text or "")[:600]),
                        }
                    },
                )
        except Exception:
            pass

        # 3. Path traversal indicator
        try:
            resp, req_label = await _send_probe("../../../../etc/passwd")
            if _PATH_TRAV_PATTERNS.search(resp.text or ""):
                yield RawFinding(
                    module=self.name,
                    source_tool="dast-probe",
                    title=f"Path traversal / LFI indicator in parameter '{param}'",
                    category="path-traversal",
                    severity="critical",
                    url=url,
                    param=param,
                    cwe_ids=[22],
                    owasp_top10="A01:2021",
                    confirmed=True,
                    raw_output="System file marker detected in response",
                    remediation_summary="Validate file paths against an allowlist and never pass raw user input to filesystem APIs.",
                    extra={
                        "evidence": {
                            "request_data": redact_secrets(req_label),
                            "response_excerpt": redact_secrets((resp.text or "")[:600]),
                        }
                    },
                )
        except Exception:
            pass


def _with_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))
