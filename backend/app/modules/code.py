"""
M5 Code & Dependencies module (Phase 5).

Capabilities:
  1. SAST: Wraps Semgrep (OWASP rule packs) with built-in pattern fallback.
  2. Secrets: Wraps Gitleaks (including git history) with built-in detector fallback.
     All detected secrets are masked/redacted before storage.
  3. SCA: Wraps OSV-Scanner / Trivy on lockfiles with built-in parser fallback.
  4. Live-site JS library fingerprinting (retire.js-style) via ScopeEnforcingClient.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import structlog

from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope
from app.modules import register
from app.modules.base import BaseModule, RawFinding

logger = structlog.get_logger(__name__)

# ── Secret patterns (fallback when gitleaks binary is absent) ─────────────────
_SECRET_RULES: List[Tuple[str, re.Pattern[str], str]] = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "critical"),
    ("GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b"), "critical"),
    ("Private Key Header", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), "critical"),
    ("Hardcoded API Secret", re.compile(r"""(?i)(?:api_key|secret_key|aws_secret_access_key|db_password)\s*[:=]\s*["']([^"'\s]{8,})["']"""), "high"),
]

# ── SAST patterns (fallback when semgrep binary is absent) ────────────────────
_SAST_RULES: List[Tuple[str, re.Pattern[str], str, int, str]] = [
    ("Use of eval() / exec() on potentially untrusted input", re.compile(r"\b(?:eval|exec)\s*\("), "high", 95, "Avoid eval()/exec(); use safe parsers such as json.loads() or ast.literal_eval()."),
    ("Subprocess invocation with shell=True", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True"), "high", 78, "Pass argument lists to subprocess with shell=False to prevent OS command injection."),
    ("Unsafe yaml.load() without SafeLoader", re.compile(r"yaml\.load\s*\([^)]*\)"), "high", 502, "Use yaml.safe_load() instead of yaml.load() to prevent arbitrary object deserialization."),
    ("Potential SQL injection via f-string/concatenation", re.compile(r"""(?i)(?:execute|cursor\.execute)\s*\(\s*f["'](?:SELECT|INSERT|UPDATE|DELETE)\b"""), "critical", 89, "Use parameterized queries instead of string interpolation in SQL statements."),
]

# ── Known vulnerable packages (offline SCA fallback) ──────────────────────────
_VULN_PACKAGES: Dict[Tuple[str, str], Tuple[str, str, str]] = {
    # (pkg_lower, version_prefix): (cve_id, severity, summary)
    ("lodash", "4.17.15"): ("CVE-2020-8203", "high", "lodash < 4.17.19 prototype pollution"),
    ("jquery", "3.4.1"): ("CVE-2020-11022", "medium", "jQuery < 3.5.0 HTML/XSS vulnerability"),
    ("log4j-core", "2.14.1"): ("CVE-2021-44228", "critical", "Apache Log4j2 JNDI RCE (Log4Shell)"),
    ("pyyaml", "5.3.1"): ("CVE-2020-14343", "critical", "PyYAML < 5.4 arbitrary code execution via yaml.load"),
    ("flask", "0.12"): ("CVE-2018-1000656", "high", "Flask < 0.12.3 DoS via JSON/memory"),
}

# ── Live-site JS library fingerprinting ───────────────────────────────────────
_JS_FINGERPRINTS: List[Tuple[str, re.Pattern[str], Tuple[int, ...], str, str]] = [
    # (lib_name, regex_with_version_group, min_safe_tuple, cve_id, severity)
    ("jquery", re.compile(r"jquery[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (3, 5, 0), "CVE-2020-11022", "medium"),
    ("lodash", re.compile(r"lodash[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (4, 17, 21), "CVE-2020-8203", "high"),
    ("angular", re.compile(r"angular[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (1, 8, 0), "CVE-2019-10768", "medium"),
    ("bootstrap", re.compile(r"bootstrap[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", re.I), (4, 3, 1), "CVE-2019-8331", "medium"),
]


def _iter_safe_source_files(
    root: Path,
    *,
    max_files: int = 5000,
    max_file_bytes: int = 1_000_000,
) -> Iterator[Path]:
    """Iterate regular files inside `root` without following symlinks or escaping `root`."""
    root_resolved = root.resolve()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames[:] = [
            d
            for d in dirnames
            if d != ".git" and not (Path(dirpath) / d).is_symlink()
        ]
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.is_symlink():
                continue
            try:
                resolved = p.resolve()
                if not resolved.is_relative_to(root_resolved):
                    continue
                if not resolved.is_file() or resolved.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            yield resolved
            count += 1
            if count >= max_files:
                return


def mask_secret(value: str) -> str:
    """Redact secret material so raw credentials are never stored."""
    if not value or len(value) <= 6:
        return "[REDACTED]"
    return f"{value[:4]}****[REDACTED]"


@register("code")
class CodeModule(BaseModule):
    name = "code"
    description = "M5 Code & Dependencies — Semgrep, Gitleaks, OSV-Scanner/Trivy, live JS fingerprinting"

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
        cfg = config or {}
        source_dir = cfg.get("source_dir")

        if source_dir:
            root = Path(source_dir)
            if root.exists():
                async for f in self._run_semgrep(root):
                    yield f
                async for f in self._run_gitleaks(root):
                    yield f
                async for f in self._run_osv(root):
                    yield f

        if target_url and urlparse(target_url).scheme in ("http", "https"):
            enforce_scope(target_url, scope)
            async for f in self._fingerprint_live_js(target_url, scope):
                yield f

    # ── Semgrep (SAST) ────────────────────────────────────────────────────────

    async def _run_semgrep(self, root: Path) -> AsyncIterator[RawFinding]:
        semgrep_bin = shutil.which("semgrep")
        if semgrep_bin:
            try:
                res = await run_isolated_subprocess(
                    [semgrep_bin, "--config", "p/owasp-top-ten", "--json", "--quiet", str(root)],
                    timeout=180.0,
                    cpu_secs=settings.SUBPROCESS_CPU_SECS,
                    memory_mb=settings.SUBPROCESS_MEMORY_MB,
                )
                findings = self.parse_semgrep_json(res.stdout, root)
                for f in findings:
                    yield f
                return
            except Exception as exc:
                logger.warning("semgrep_failed_fallback", error=str(exc))

        for f in self._builtin_sast(root):
            yield f

    @classmethod
    def parse_semgrep_json(cls, raw_json: str, root: Path) -> List[RawFinding]:
        if not raw_json.strip():
            return []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        findings: List[RawFinding] = []
        sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        for res in data.get("results", []):
            extra = res.get("extra", {})
            meta = extra.get("metadata", {})
            cwes = []
            for c in meta.get("cwe", []) or []:
                m = re.search(r"CWE-(\d+)", str(c), re.I)
                if m:
                    cwes.append(int(m.group(1)))
            rel_path = res.get("path", "")
            try:
                rel_path = str(Path(rel_path).relative_to(root))
            except Exception:
                pass
            findings.append(
                RawFinding(
                    module="code",
                    source_tool="semgrep",
                    title=extra.get("message") or res.get("check_id", "Semgrep finding"),
                    category="sast",
                    severity=sev_map.get(str(extra.get("severity", "")).upper(), "medium"),
                    file_path=rel_path,
                    line_number=res.get("start", {}).get("line"),
                    cwe_ids=cwes or [703],
                    owasp_top10="A03:2021",
                    confirmed=False,
                    remediation_summary=meta.get("fix") or "Review and fix the insecure code pattern.",
                )
            )
        return findings

    def _builtin_sast(self, root: Path) -> List[RawFinding]:
        findings: List[RawFinding] = []
        root_resolved = root.resolve()
        for path in _iter_safe_source_files(root_resolved):
            if path.suffix.lower() not in (".py", ".js", ".ts", ".php"):
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            rel = str(path.relative_to(root_resolved))
            for lineno, line in enumerate(lines, 1):
                for title, pat, sev, cwe, rem in _SAST_RULES:
                    if pat.search(line):
                        findings.append(
                            RawFinding(
                                module=self.name,
                                source_tool="sast-builtin",
                                title=title,
                                category="sast",
                                severity=sev,
                                file_path=rel,
                                line_number=lineno,
                                cwe_ids=[cwe],
                                owasp_top10="A03:2021",
                                confirmed=False,
                                raw_output=line.strip()[:200],
                                remediation_summary=rem,
                            )
                        )
        return findings

    # ── Gitleaks (Secrets, with git history) ──────────────────────────────────

    async def _run_gitleaks(self, root: Path) -> AsyncIterator[RawFinding]:
        gitleaks_bin = shutil.which("gitleaks")
        if gitleaks_bin:
            try:
                cmd = [gitleaks_bin, "detect", "--source", str(root), "--report-format", "json", "--report-path", "-"]
                if not (root / ".git").exists():
                    cmd.append("--no-git")
                res = await run_isolated_subprocess(
                    cmd,
                    timeout=120.0,
                    cpu_secs=settings.SUBPROCESS_CPU_SECS,
                    memory_mb=settings.SUBPROCESS_MEMORY_MB,
                )
                for f in self.parse_gitleaks_json(res.stdout):
                    yield f
                return
            except Exception as exc:
                logger.warning("gitleaks_failed_fallback", error=str(exc))

        for f in self._builtin_secret_scan(root):
            yield f

    @classmethod
    def parse_gitleaks_json(cls, raw_json: str) -> List[RawFinding]:
        if not raw_json.strip():
            return []
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        findings: List[RawFinding] = []
        for item in items:
            masked = mask_secret(str(item.get("Secret", "")))
            findings.append(
                RawFinding(
                    module="code",
                    source_tool="gitleaks",
                    title=f"Hardcoded secret detected ({item.get('RuleID', 'secret')})",
                    category="secret",
                    severity="critical",
                    file_path=item.get("File"),
                    line_number=item.get("StartLine"),
                    cwe_ids=[798],
                    owasp_top10="A07:2021",
                    confirmed=True,
                    raw_output=f"Redacted match: {masked} (commit: {item.get('Commit', 'working-tree')[:10]})",
                    remediation_summary="Revoke and rotate the exposed credential immediately, remove it from source/git history, and load secrets from a secret manager.",
                )
            )
        return findings

    def _builtin_secret_scan(self, root: Path) -> List[RawFinding]:
        findings: List[RawFinding] = []
        root_resolved = root.resolve()
        for path in _iter_safe_source_files(root_resolved):
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            rel = str(path.relative_to(root_resolved))
            for lineno, line in enumerate(lines, 1):
                for name, pat, sev in _SECRET_RULES:
                    m = pat.search(line)
                    if m:
                        masked = mask_secret(m.group(1))
                        findings.append(
                            RawFinding(
                                module=self.name,
                                source_tool="gitleaks-builtin",
                                title=f"Exposed secret: {name}",
                                category="secret",
                                severity=sev,
                                file_path=rel,
                                line_number=lineno,
                                cwe_ids=[798],
                                owasp_top10="A07:2021",
                                confirmed=True,
                                raw_output=f"Redacted match: {masked}",
                                remediation_summary="Revoke and rotate the exposed credential immediately and move secrets to environment/secret management.",
                            )
                        )
        return findings

    # ── OSV-Scanner / SCA ─────────────────────────────────────────────────────

    async def _run_osv(self, root: Path) -> AsyncIterator[RawFinding]:
        osv_bin = shutil.which("osv-scanner")
        if osv_bin:
            try:
                res = await run_isolated_subprocess(
                    [osv_bin, "--format", "json", "-r", str(root)],
                    timeout=120.0,
                    cpu_secs=settings.SUBPROCESS_CPU_SECS,
                    memory_mb=settings.SUBPROCESS_MEMORY_MB,
                )
                for f in self.parse_osv_json(res.stdout):
                    yield f
                return
            except Exception as exc:
                logger.warning("osv_failed_fallback", error=str(exc))

        for f in self._builtin_sca(root):
            yield f

    @classmethod
    def parse_osv_json(cls, raw_json: str) -> List[RawFinding]:
        if not raw_json.strip():
            return []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        findings: List[RawFinding] = []
        for res in data.get("results", []):
            src_path = res.get("source", {}).get("path", "")
            for pkg_entry in res.get("packages", []):
                pkg_info = pkg_entry.get("package", {})
                pkg_name = pkg_info.get("name", "unknown")
                pkg_ver = pkg_info.get("version", "")
                for vuln in pkg_entry.get("vulnerabilities", []):
                    aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
                    findings.append(
                        RawFinding(
                            module="code",
                            source_tool="osv-scanner",
                            title=f"Vulnerable dependency {pkg_name}=={pkg_ver} ({vuln.get('id', '')})",
                            category="vulnerable-dependency",
                            severity="high",
                            file_path=src_path,
                            cwe_ids=[1104],
                            cve_ids=aliases,
                            owasp_top10="A06:2021",
                            confirmed=True,
                            raw_output=vuln.get("summary", "")[:300],
                            remediation_summary=f"Upgrade {pkg_name} to a non-vulnerable version.",
                        )
                    )
        return findings

    def _builtin_sca(self, root: Path) -> List[RawFinding]:
        findings: List[RawFinding] = []
        root_resolved = root.resolve()
        for req in _iter_safe_source_files(root_resolved):
            if not (req.name.startswith("requirements") and req.suffix == ".txt"):
                continue
            rel = str(req.relative_to(root_resolved))
            for lineno, line in enumerate(req.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*==\s*([0-9A-Za-z.\-]+)", line)
                if not m:
                    continue
                pkg, ver = m.group(1).lower(), m.group(2)
                if (pkg, ver) in _VULN_PACKAGES:
                    cve_id, sev, summary = _VULN_PACKAGES[(pkg, ver)]
                    findings.append(
                        RawFinding(
                            module=self.name,
                            source_tool="sca-builtin",
                            title=f"Vulnerable dependency {pkg}=={ver} ({cve_id})",
                            category="vulnerable-dependency",
                            severity=sev,
                            file_path=rel,
                            line_number=lineno,
                            cwe_ids=[1104],
                            cve_ids=[cve_id],
                            owasp_top10="A06:2021",
                            confirmed=True,
                            raw_output=summary,
                            remediation_summary=f"Upgrade {pkg} to a patched release addressing {cve_id}.",
                        )
                    )
        return findings

    # ── Live-site JS library fingerprinting ───────────────────────────────────

    async def _fingerprint_live_js(
        self, target_url: str, scope: ScopeAllowlist
    ) -> AsyncIterator[RawFinding]:
        try:
            async with ScopeEnforcingClient(scope, rate_limit_rps=5.0) as client:
                resp = await client.get(target_url)
        except Exception:
            return

        html = resp.text or ""
        target_host = (urlparse(target_url).hostname or "").lower()
        for tag in re.findall(r"""<script\b[^>]+src\s*=\s*["']([^"']+)["'][^>]*>""", html, re.I):
            src = tag
            abs_src = urljoin(target_url, src)
            parsed_src = urlparse(abs_src)
            src_host = (parsed_src.hostname or "").lower()

            # Flag external third-party scripts missing Subresource Integrity (SRI)
            full_tag_match = re.search(
                rf"""<script\b[^>]*src\s*=\s*["']{re.escape(src)}["'][^>]*>""", html, re.I
            )
            if (
                full_tag_match
                and parsed_src.scheme == "https"
                and src_host
                and src_host != target_host
                and "integrity=" not in full_tag_match.group(0).lower()
            ):
                yield RawFinding(
                    module=self.name,
                    source_tool="js-sri-check",
                    title=f"External script missing Subresource Integrity (SRI): {src_host}",
                    category="missing-sri",
                    severity="low",
                    url=abs_src,
                    cwe_ids=[353],
                    owasp_top10="A08:2021",
                    confirmed=True,
                    raw_output=f"Tag missing integrity attribute: {abs_src[:200]}",
                    remediation_summary="Add 'integrity=\"sha384-...\"' and 'crossorigin=\"anonymous\"' attributes to external CDN <script> tags.",
                )

            try:
                enforce_scope(abs_src, scope)
            except (ScopeViolation, SSRFBlocked):
                continue

            for lib_name, pat, min_safe, cve_id, sev in _JS_FINGERPRINTS:
                m = pat.search(abs_src)
                if not m:
                    continue
                ver_str = m.group(1)
                ver_tuple = tuple(int(p) for p in ver_str.split(".")[:3])
                if ver_tuple < min_safe:
                    yield RawFinding(
                        module=self.name,
                        source_tool="js-fingerprint",
                        title=f"Outdated frontend JS library {lib_name} {ver_str} ({cve_id})",
                        category="outdated-js-library",
                        severity=sev,
                        url=abs_src,
                        cwe_ids=[1104],
                        cve_ids=[cve_id],
                        owasp_top10="A06:2021",
                        confirmed=True,
                        raw_output=f"Script reference: {abs_src}",
                        remediation_summary=f"Upgrade {lib_name} to >= {'.'.join(map(str, min_safe))}.",
                    )

        # Scan inline <script> blocks on live page for exposed cloud/API tokens
        for inline_js in re.findall(r"""<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>""", html, re.I | re.S):
            for sec_name, pat, sev in _SECRET_RULES[:3]:
                m = pat.search(inline_js)
                if m:
                    yield RawFinding(
                        module=self.name,
                        source_tool="live-js-secret",
                        title=f"Client-side exposed secret in inline script: {sec_name}",
                        category="secret",
                        severity=sev,
                        url=target_url,
                        cwe_ids=[798],
                        owasp_top10="A07:2021",
                        confirmed=True,
                        raw_output=f"Redacted match: {mask_secret(m.group(1))}",
                        remediation_summary="Never embed private keys or cloud credentials in client-side JavaScript; move secrets server-side and rotate compromised keys immediately.",
                    )
