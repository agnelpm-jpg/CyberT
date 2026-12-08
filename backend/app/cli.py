"""
CyberT — Every Website Has Secrets. We're Here for the Tea.

Production-grade command-line security assessment platform.
Provides both subcommands (`cybert scan`, `cybert targets`, ...) and a full
interactive terminal hub (`cybert`) with strict input/output hardening.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, TypeVar
from urllib.parse import urlparse

import click
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.egress_proxy import LoopbackEgressProxy
from app.core.http_client import ScopeEnforcingClient
from app.core.ownership import (
    SignedAuthError,
    VerificationMethod,
    VerificationStatus,
    generate_ed25519_keypair,
    generate_verification_token,
    load_trusted_disk_signers,
    sign_authorization_envelope,
    validate_evidence_magic_bytes,
    verify_ownership,
    verify_signed_authorization_bytes,
)
from app.core.passwords import generate_api_key, hash_password
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope
from app.core.validators import (
    ValidationError,
    sanitize_terminal_text,
    validate_cron,
    validate_domain,
    validate_non_empty,
    validate_ports,
    validate_report_name,
    validate_url,
)
from app.db import session as _db_session
from app.db.session import AsyncSessionFactory, init_db
from app.models.auth import ApiKeyRecord, OperatorUser, TrustedSignerKey, UserRole
from app.models.finding import AuditLog, Evidence, Finding, FindingStatus, Severity
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.schedule import ScanSchedule
from app.models.target import Target, TargetStatus
from app.modules import registry, resolve_depth_plan
from app.modules.api_test import ApiTestModule
from app.modules.base import BaseModule, RawFinding
from app.modules.code import CodeModule
from app.modules.ports import TOP_PORTS
from app.services.api_importer import import_api_spec
from app.services.archive_safety import safe_extract_zip_file
from app.services.cve_enrichment import enrich_cves
from app.services.dedup import deduplicate_raw_findings, redact_secrets
from app.services.diff import diff_findings
from app.services.docker_orchestrator import (
    check_docker_ready,
    is_loopback_target,
    should_activate_docker,
    try_execute_max_docker_modules,
)
from app.services.normalizer import apply_cve_risk_rescore, build_evidence, normalize_finding
from app.services.remediation import get_remediation
from app.services.reporter import (
    render_html_report,
    render_pdf_report,
    render_sarif_report,
    save_report_bundle,
)
from app.services.scan_runner import enforce_target_ready_for_scan
from app.services.storage import storage_service
from app.workers.scan_tasks import cron_matches

T = TypeVar("T")

APP_NAME = "CyberT"
APP_TAGLINE = "Every Website Has Secrets. We're Here for the Tea."

_BANNER = r"""
   ____      _               _____
  / ___|   _| |__   ___ _ __|_   _|
 | |  | | | | '_ \ / _ \ '__| | |
 | |__| |_| | |_) |  __/ |    | |
  \____\__, |_.__/ \___|_|    |_|
       |___/
"""

_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {s: idx for idx, s in enumerate(_SEV_ORDER)}
_SEV_COLOR = {
    "critical": "bright_red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "white",
}
_MODULE_LABELS = {
    "recon": "Recon & HTTP/TLS/DNS Posture",
    "ports": "Port Scan, Banners & CVEs",
    "dast": "Web Crawl & DAST Probes",
    "code": "Live JS & Source Fingerprinting",
    "sandbox": "Isolated DOM & Redirect Analysis",
    "api_test": "API Boundary Fuzz & Rate-Limit Probe",
}
_NATIVE_TOOLS_INFO = (
    ("nmap", "sudo apt install nmap", "Built-in async TCP + CVE banner scanner"),
    ("nuclei", "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "Built-in scope-enforced DAST crawler & probes"),
    ("semgrep", ".venv/bin/pip install semgrep", "Built-in Python SAST pattern engine"),
    ("gitleaks", "sudo apt install gitleaks", "Built-in secret & token regex/entropy scanner"),
    ("osv-scanner", "go install github.com/google/osv-scanner/cmd/osv-scanner@latest", "Built-in curated dependency CVE matcher"),
    ("testssl.sh", "sudo apt install testssl.sh", "Built-in Python TLS/cert inspector"),
    ("git", "sudo apt install git", "Required only for `cybert code-scan git`"),
)
_MAX_AUTH_DOC_BYTES = settings.MAX_AUTH_DOC_BYTES
_SIGNED_ENVELOPE_EXTS = {".json", ".cauth"}
_REVIEW_EVIDENCE_EXTS = {".pdf", ".png", ".jpg", ".jpeg"}


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(level=level, stream=sys.stderr)
    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
    )


def _run(coro):
    async def _wrapped():
        try:
            return await coro
        finally:
            await _db_session.engine.dispose()

    return asyncio.run(_wrapped())


def _actor_name() -> str:
    return f"cli:{os.environ.get('USER') or 'operator'}"


def _is_internal_host(hostname: str) -> bool:
    if hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(hostname)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _print_banner() -> None:
    click.secho(_BANNER.rstrip("\n"), fg="bright_green", bold=True)
    click.secho(f"  {APP_NAME} — {APP_TAGLINE}", fg="bright_white", bold=True)
    click.secho("  " + "─" * 58, fg="green")


def _prompt_validated(
    label: str,
    validator: Callable[[str], T],
    *,
    default: Optional[str] = None,
) -> T:
    """Loop until the operator supplies a non-null, valid input."""
    while True:
        prompt_kwargs: Dict[str, Any] = {"type": str, "show_default": bool(default)}
        if default is not None:
            prompt_kwargs["default"] = default
        raw = click.prompt(label, **prompt_kwargs)
        try:
            return validator(raw)
        except ValidationError as exc:
            click.secho(f"  [!] Invalid input: {exc}", fg="red")


def _prompt_choice(label: str, valid: Sequence[str], *, default: Optional[str] = None) -> str:
    """Strictly prompt for one of *valid* options (case-insensitive; never accepts empty/invalid)."""
    normalized = {v.lower(): v for v in valid}
    opts_display = "/".join(valid)
    while True:
        raw = click.prompt(f"{label} ({opts_display})", default=default or "", show_default=bool(default), type=str)
        key = raw.strip().lower()
        if not key:
            click.secho(f"  [!] Selection cannot be empty. Choose one of: {opts_display}.", fg="red")
            continue
        if key in normalized:
            return normalized[key]
        click.secho(f"  [!] Invalid choice {raw!r}. Choose one of: {opts_display}.", fg="red")


def _sev_badge(sev: str) -> str:
    s = (sev or "info").lower()
    return click.style(f"{s.upper():<8}", fg=_SEV_COLOR.get(s, "white"), bold=(s in ("critical", "high")))


def _threshold_breached(findings: Sequence[Finding], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    limit = _SEV_RANK[fail_on.lower()]
    return any(
        _SEV_RANK.get((f.severity_raw or "info").lower(), 99) <= limit
        and f.status != FindingStatus.FALSE_POSITIVE.value
        for f in findings
    )


async def _resolve_by_prefix(db: AsyncSession, model, raw_id: str, label: str):
    """Look up ORM entity by exact UUID or unambiguous hex prefix."""
    cleaned = validate_non_empty(raw_id, f"{label} ID", max_len=64)
    try:
        uid = uuid.UUID(cleaned)
        obj = await db.get(model, uid)
        if not obj:
            raise click.ClickException(f"{label} {raw_id!r} not found.")
        return obj
    except ValueError:
        prefix = cleaned.lower().replace("-", "")
        if len(prefix) < 4 or not all(c in "0123456789abcdef" for c in prefix):
            raise click.ClickException(f"Provide a full UUID or at least 4 hex characters for {label}.")
        rows = (await db.execute(select(model))).scalars().all()
        matches = [r for r in rows if r.id.hex.startswith(prefix)]
        if not matches:
            raise click.ClickException(f"{label} matching {raw_id!r} not found.")
        if len(matches) > 1:
            raise click.ClickException(f"Ambiguous {label} prefix {raw_id!r}; matches {len(matches)} records.")
        return matches[0]


def _render_severity_bars(findings: Sequence[Finding]) -> None:
    counts = {s: 0 for s in _SEV_ORDER}
    for f in findings:
        counts[(f.severity_raw or "info").lower()] = counts.get((f.severity_raw or "info").lower(), 0) + 1
    peak = max(counts.values()) or 1
    click.secho("\n  Severity Distribution", bold=True)
    click.echo("  " + "-" * 48)
    for sev in _SEV_ORDER:
        cnt = counts[sev]
        bar_len = int(round((cnt / peak) * 24)) if cnt else 0
        bar = click.style("█" * bar_len, fg=_SEV_COLOR[sev]) if bar_len else ""
        pad = " " * (24 - bar_len)
        click.echo(f"  {_sev_badge(sev)} | {bar}{pad} {cnt}")


def _render_owasp_summary(findings: Sequence[Finding]) -> None:
    buckets: Dict[str, int] = {}
    for f in findings:
        key = sanitize_terminal_text(f.owasp_top10 or "Unmapped", max_len=24)
        buckets[key] = buckets.get(key, 0) + 1
    if not buckets:
        return
    click.secho("\n  OWASP Top 10 Coverage", bold=True)
    click.echo("  " + "-" * 48)
    for k, cnt in sorted(buckets.items(), key=lambda item: item[1], reverse=True)[:6]:
        click.echo(f"  {k:<14} : {cnt}")


def _render_module_telemetry(module_results: Optional[Dict[str, Any]]) -> None:
    if not module_results:
        return
    click.secho("\n  Module Execution & Engine Provenance", bold=True)
    click.echo(f"  {'MODULE':<11} {'STATUS':<19} {'ENGINE':<24} {'HITS':>5}  {'TIME'}")
    click.echo("  " + "-" * 78)
    for mod_name, info in module_results.items():
        data = info or {}
        st = str(data.get("status", "unknown")).upper()
        st_fg = "bright_green" if st == "COMPLETED" else ("yellow" if st in ("SKIPPED", "TIMED_OUT") else "red")
        eng = sanitize_terminal_text(str(data.get("engine") or "-"), max_len=23)
        cnt = int(data.get("findings", 0))
        dur = f"{float(data.get('duration_ms', 0)) / 1000:.2f}s" if "duration_ms" in data else "-"
        st_col = click.style(f"{st:<19}", fg=st_fg)
        click.echo(f"  {sanitize_terminal_text(mod_name, max_len=10):<11} {st_col} {eng:<24} {cnt:>5}  {dur}")


def _print_findings_table(findings: Sequence[Finding]) -> None:
    if not findings:
        click.secho("\n  Clean scan — zero vulnerabilities detected.", fg="green")
        return
    verified_cnt = sum(1 for f in findings if f.confirmed)
    review_cnt = len(findings) - verified_cnt
    click.secho(f"\n  Findings ({len(findings)}: {verified_cnt} verified, {review_cnt} heuristic/review)", bold=True)
    click.echo(f"  {'ID':<10} {'SEV':<8} {'PROOF':<9} {'RISK':>5}  {'CATEGORY':<20} {'TITLE'}")
    click.echo("  " + "-" * 94)
    ordered = sorted(findings, key=lambda x: x.risk_score or 0.0, reverse=True)
    for f in ordered:
        score = f"{f.risk_score:.1f}" if f.risk_score is not None else "  -"
        proof = click.style("VERIFIED ", fg="bright_green") if f.confirmed else click.style("REVIEW   ", fg="yellow")
        cat = sanitize_terminal_text(f.category, max_len=20)
        title = sanitize_terminal_text(f.title, max_len=42)
        click.echo(
            f"  {str(f.id)[:8]:<10} {_sev_badge(f.severity_raw)} {proof} {score:>5}  "
            f"{cat:<20} {title}"
        )


def _print_executive_summary(
    scan_obj: Scan,
    target: Target,
    url: str,
    depth: str,
    findings: Sequence[Finding],
    elapsed_secs: float,
) -> None:
    peak_risk = max((f.risk_score or 0.0 for f in findings), default=0.0)
    status_fg = (
        "bright_green"
        if scan_obj.status == ScanStatus.COMPLETED.value
        else ("yellow" if scan_obj.status == ScanStatus.PARTIALLY_COMPLETED.value else "red")
    )
    click.echo("")
    click.secho("  ╭──────────────────────────────────────────────────────────────╮", fg="green")
    click.secho(f"  │ {APP_NAME}: {APP_TAGLINE:<53}│", fg="bright_white", bold=True)
    click.secho("  ╰──────────────────────────────────────────────────────────────╯", fg="green")
    click.echo(f"  Scan ID     : {scan_obj.id}")
    click.echo("  Outcome     : ", nl=False)
    click.secho(scan_obj.status.upper(), fg=status_fg, bold=True)
    click.echo(f"  Target      : {sanitize_terminal_text(url, max_len=80)} ({target.verification_method})")
    if target.verification_method == "operator_attestation":
        click.secho("  Provenance  : Operator Attestation (non-cryptographic verification)", fg="yellow")
    click.echo(f"  Mode/Depth  : {scan_obj.mode} / {depth} ({elapsed_secs:.2f}s)")
    click.echo(
        f"  Totals      : {len(findings)} finding(s) | "
        f"Critical={scan_obj.critical_count} High={scan_obj.high_count} PeakRisk={peak_risk:.1f}/10"
    )


def _finding_to_dict(f: Finding) -> Dict[str, Any]:
    return {
        "id": str(f.id),
        "scan_id": str(f.scan_id),
        "target_id": str(f.target_id),
        "module": f.module,
        "source_tool": f.source_tool,
        "title": f.title,
        "category": f.category,
        "severity": f.severity_raw,
        "risk_score": f.risk_score,
        "confirmed": f.confirmed,
        "status": f.status,
        "cwe_ids": f.cwe_ids,
        "cve_ids": f.cve_ids,
        "owasp_top10": f.owasp_top10,
        "asvs_refs": f.asvs_refs,
        "nist_controls": f.nist_controls,
        "cvss_score": f.cvss_score,
        "epss_score": f.epss_score,
        "kev_listed": f.kev_listed,
        "url": f.url,
        "param": f.param,
        "file_path": f.file_path,
        "line_number": f.line_number,
        "port": f.port,
        "remediation": f.remediation_summary,
    }


def _find_host_binary(name: str) -> Optional[str]:
    search_path = os.pathsep.join(
        [
            os.environ.get("PATH", ""),
            str(Path(sys.executable).parent),
            str(Path.home() / ".local" / "bin"),
            str(Path.home() / "go" / "bin"),
        ]
    )
    found = shutil.which(name, path=search_path)
    if not found and name == "testssl.sh":
        # Debian/Ubuntu packages testssl.sh as `/usr/bin/testssl`.
        found = shutil.which("testssl", path=search_path)
    return found


def _detect_module_engine(mod_name: str, hits: Sequence[RawFinding]) -> str:
    tools = sorted({h.source_tool for h in hits if h.source_tool})
    if mod_name == "ports":
        return "nmap (native)" if _find_host_binary("nmap") else "python-tcp"
    if mod_name == "recon":
        base = "testssl" if _find_host_binary("testssl.sh") else "python-ssl"
        return f"httpx+dns+{base}"
    if mod_name == "dast":
        parts = ["crawler"]
        if settings.ZAP_ENABLED:
            parts.append("zap")
        if settings.NUCLEI_ENABLED and _find_host_binary("nuclei"):
            parts.append("nuclei")
        return "+".join(parts)
    if mod_name == "sandbox":
        return "docker-sandbox" if (settings.SANDBOX_DOCKER_ENABLED and shutil.which("docker")) else "inprocess-dom"
    if mod_name == "api_test":
        return "fuzzer+rate-limit"
    return ",".join(tools[:2]) if tools else "builtin"


async def _execute_scan_pipeline(
    db: AsyncSession,
    *,
    target: Target,
    url: str,
    depth: str,
    modules: List[str],
    mode: str,
    output_dir: Path,
    active_confirmed: bool,
    allow_internal: bool,
    rate_limit_burst: Optional[int] = None,
    previous_scan_id: Optional[uuid.UUID] = None,
    show_progress: bool = False,
) -> tuple[Scan, List[Finding], Dict[str, str], float]:
    """Shared scan runner used by `scan`, `scans retest`, and `schedules run-due`."""
    t_start = time.monotonic()
    effective_internal = bool(target.allow_internal and (allow_internal or settings.ALLOW_INTERNAL_TARGETS))
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    allowed_ports = set(target.allowed_ports or [80, 443, port])
    scope = ScopeAllowlist(
        allowed_hosts=target.allowed_hosts or [target.domain],
        allowed_ips=target.allowed_ips or [],
        allowed_ports=allowed_ports,
        allow_internal=effective_internal,
    )
    try:
        enforce_scope(url, scope)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise click.ClickException(f"Scope/SSRF policy blocked scan: {exc}")

    if mode == ScanMode.ACTIVE.value and not active_confirmed:
        raise click.ClickException("Active/deep scan requires --authorized confirmation.")

    actor = _actor_name()
    scan_config: Dict[str, Any] = {"depth": depth, "target_url": url}
    if rate_limit_burst is not None:
        scan_config["rate_limit_burst"] = rate_limit_burst
    elif depth == "max":
        scan_config["rate_limit_burst"] = 40 if settings.in_docker else 10

    scan = Scan(
        target_id=target.id,
        mode=mode,
        modules=modules,
        config=scan_config,
        active_confirmed=active_confirmed,
        active_confirmed_at=datetime.now(timezone.utc) if active_confirmed else None,
        previous_scan_id=previous_scan_id,
        status=ScanStatus.RUNNING.value,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.flush()
    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="scan.started",
        actor=actor,
        details={"url": url, "depth": depth, "mode": mode, "modules": modules},
    ))

    raw_collected: List[RawFinding] = []
    module_results: Dict[str, Any] = {}
    failed_modules: List[str] = []
    any_succeeded = False
    total_mods = len(modules)
    docker_handled: set[str] = set()
    docker_checked = False
    for idx, mod_name in enumerate(modules, 1):
        if mod_name in docker_handled:
            continue
        if (
            not docker_checked
            and depth == "max"
            and scan.mode == ScanMode.ACTIVE.value
            and mod_name in ("sandbox", "api_test")
            and "sandbox" in modules
            and "api_test" in modules
        ):
            docker_checked = True
            if should_activate_docker(depth) and not is_loopback_target(url):
                ready, _ = await check_docker_ready()
                if ready:
                    if show_progress:
                        click.echo(
                            f"  [{idx}-{min(idx + 1, total_mods)}/{total_mods}] Activating Docker container (M6 Sandbox + M4 Load Test)...",
                            nl=False,
                        )
                    docker_res = await try_execute_max_docker_modules(
                        target_url=url,
                        scope=scope,
                        depth=depth,
                        planned_modules=modules,
                        rate_limit_burst=rate_limit_burst,
                    )
                    if docker_res is not None:
                        d_findings, d_meta, docker_handled = docker_res
                        raw_collected.extend(d_findings)
                        module_results.update(d_meta)
                        for d_mod, d_info in d_meta.items():
                            if d_info.get("status") == "completed":
                                any_succeeded = True
                            else:
                                failed_modules.append(d_mod)
                        if show_progress:
                            if any(m.get("status") == "failed" for m in d_meta.values()):
                                err_txt = next(iter(d_meta.values())).get("error", "container failed")
                                click.secho(f" ERROR: {sanitize_terminal_text(str(err_txt), max_len=90)}", fg="red")
                            else:
                                api_info = d_meta.get("api_test", {})
                                click.secho(
                                    f" {len(d_findings)} raw hit(s) via {api_info.get('engine')} (teardown verified)",
                                    fg="bright_green",
                                )
                        continue
        mod_cls = registry.get(mod_name)
        if not mod_cls:
            module_results[mod_name] = {"status": "failed", "findings": 0, "error": "Unknown module"}
            failed_modules.append(mod_name)
            continue
        mod = mod_cls()
        if not mod.can_run(scan.mode):
            module_results[mod_name] = {"status": "skipped", "findings": 0}
            any_succeeded = True
            continue
        if show_progress:
            label = _MODULE_LABELS.get(mod_name, mod_name)
            click.echo(f"  [{idx}/{total_mods}] {label}...", nl=False)
        mod_t0 = time.monotonic()
        mod_hits = 0
        try:
            async def _run_one():
                hits: List[RawFinding] = []
                if type(mod).run_async is not BaseModule.run_async:
                    async for raw in mod.run_async(url, scope, scan.mode, scan.config):
                        hits.append(raw)
                else:
                    for raw in mod.run(url, scope, scan.mode, scan.config):
                        hits.append(raw)
                return hits

            mod_findings = await asyncio.wait_for(_run_one(), timeout=float(settings.MODULE_TIMEOUT_SECS))
            raw_collected.extend(mod_findings)
            mod_hits = len(mod_findings)
            any_succeeded = True
            eng_name = _detect_module_engine(mod_name, mod_findings)
            module_results[mod_name] = {
                "status": "completed",
                "engine": eng_name,
                "findings": mod_hits,
                "duration_ms": round((time.monotonic() - mod_t0) * 1000, 1),
            }
            if show_progress:
                click.secho(
                    f" {mod_hits} raw hit(s) via {eng_name} ({time.monotonic() - mod_t0:.2f}s)",
                    fg="bright_green",
                )
        except asyncio.TimeoutError:
            failed_modules.append(mod_name)
            module_results[mod_name] = {"status": "timed_out", "findings": 0, "error": f"Timed out after {settings.MODULE_TIMEOUT_SECS}s"}
            if show_progress:
                click.secho(" TIMED OUT", fg="yellow")
        except Exception as exc:
            failed_modules.append(mod_name)
            module_results[mod_name] = {"status": "failed", "findings": 0, "error": str(exc)[:300]}
            if show_progress:
                click.secho(f" ERROR: {sanitize_terminal_text(str(exc), max_len=90)}", fg="red")

    if show_progress:
        click.echo("  [+] Deduplicating, enriching CVEs, scoring & writing reports...")

    persisted: List[Finding] = []
    for raw in deduplicate_raw_findings(raw_collected):
        f = normalize_finding(raw, scan, target)
        if f.cve_ids:
            enr = await enrich_cves(f.cve_ids, online=settings.CVE_ONLINE_ENRICHMENT)
            f.cvss_score = enr.cvss_score
            f.epss_score = enr.epss_score
            f.kev_listed = enr.kev_listed
            apply_cve_risk_rescore(f, target)
        db.add(f)
        await db.flush()
        ev = build_evidence(raw, f.id)
        if ev is not None:
            db.add(ev)
        persisted.append(f)

    scan.module_results = module_results
    if failed_modules and any_succeeded:
        scan.status = ScanStatus.PARTIALLY_COMPLETED.value
        scan.error_message = f"Partial failure in module(s): {', '.join(failed_modules)}"
    elif failed_modules and not any_succeeded:
        scan.status = ScanStatus.FAILED.value
        scan.error_message = f"All executed module(s) failed: {', '.join(failed_modules)}"
    else:
        scan.status = ScanStatus.COMPLETED.value
    scan.completed_at = datetime.now(timezone.utc)
    scan.finding_count = len(persisted)
    scan.critical_count = sum(1 for f in persisted if f.severity_raw == Severity.CRITICAL.value)
    scan.high_count = sum(1 for f in persisted if f.severity_raw == Severity.HIGH.value)

    bundle = save_report_bundle(
        output_dir=output_dir,
        target_name=target.name,
        target_url=url,
        scan_id=str(scan.id),
        mode=scan.mode,
        depth=depth,
        findings=persisted,
        scan_status=scan.status,
        module_results=module_results,
        error_message=scan.error_message,
        verification_method=target.verification_method,
    )
    html_bytes = Path(bundle["html_path"]).read_bytes()
    storage_service.put_bytes(f"reports/{output_dir.name}/{scan.id}.html", html_bytes, content_type="text/html")

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action=f"scan.{scan.status}",
        actor=actor,
        details={"findings": len(persisted), "html_report": bundle["html_path"], "failed_modules": failed_modules},
    ))
    await db.commit()
    return scan, persisted, bundle, (time.monotonic() - t_start)


async def _persist_code_scan(db: AsyncSession, source_dir: Path, name: str) -> tuple[Scan, List[Finding]]:
    actor = _actor_name()
    target = Target(
        name=name,
        domain="source.local",
        allowed_hosts=[],
        allowed_ports=[],
        allow_internal=False,
        status=TargetStatus.VERIFIED.value,
        verification_method="source_archive",
        verified_at=datetime.now(timezone.utc),
    )
    db.add(target)
    await db.flush()

    scan = Scan(
        target_id=target.id,
        mode=ScanMode.PASSIVE.value,
        modules=["code"],
        config={"source_dir": str(source_dir)},
        status=ScanStatus.RUNNING.value,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.flush()

    mod = CodeModule()
    scope = ScopeAllowlist(allowed_hosts=[], allowed_ports=set(), allow_internal=False)
    raw_findings = [f async for f in mod.run_async("", scope, "passive", {"source_dir": str(source_dir)})]

    persisted: List[Finding] = []
    for raw in deduplicate_raw_findings(raw_findings):
        f = normalize_finding(raw, scan, target)
        if f.cve_ids:
            enr = await enrich_cves(f.cve_ids, online=settings.CVE_ONLINE_ENRICHMENT)
            f.cvss_score = enr.cvss_score
            f.epss_score = enr.epss_score
            f.kev_listed = enr.kev_listed
            apply_cve_risk_rescore(f, target)
        db.add(f)
        persisted.append(f)

    scan.status = ScanStatus.COMPLETED.value
    scan.completed_at = datetime.now(timezone.utc)
    scan.finding_count = len(persisted)
    scan.critical_count = sum(1 for f in persisted if f.severity_raw == Severity.CRITICAL.value)
    scan.high_count = sum(1 for f in persisted if f.severity_raw == Severity.HIGH.value)

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="code_scan.completed",
        actor=actor,
        details={"target": name, "findings": len(persisted)},
    ))
    await db.commit()
    return scan, persisted


def _safe_extract_zip_path(zip_path: Path, dest: Path) -> None:
    try:
        safe_extract_zip_file(zip_path, dest)
    except Exception as exc:
        detail = getattr(exc, "detail", str(exc))
        raise click.ClickException(detail) from exc


def _validate_git_url(git_url: str) -> ScopeAllowlist:
    try:
        cleaned = validate_url(git_url, allow_credentials=False)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scope = ScopeAllowlist(allowed_hosts=[hostname], allowed_ports={port}, allow_internal=False)
    try:
        enforce_scope(cleaned, scope)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise click.ClickException(f"Git URL blocked by SSRF/scope policy: {exc}")
    return scope


# ── Root CLI group & Interactive Command Hub ──────────────────────────────────

@click.group(invoke_without_command=True)
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """CyberT — Every Website Has Secrets. We're Here for the Tea."""
    _configure_logging(verbose)
    if ctx.invoked_subcommand is None:
        _interactive_hub(ctx)


def _hub_dashboard() -> None:
    """Display live SQLite telemetry summary inside CLI hub (zero hardcoded values)."""
    async def _stats():
        await init_db()
        async with AsyncSessionFactory() as db:
            targets = (await db.execute(select(Target))).scalars().all()
            scans = (await db.execute(select(Scan).order_by(Scan.queued_at.desc()).limit(5))).scalars().all()
            findings = (await db.execute(select(Finding))).scalars().all()
            return targets, scans, findings

    targets, scans, findings = _run(_stats())
    verified_t = sum(1 for t in targets if t.is_verified)
    open_crit_high = sum(
        1 for f in findings
        if f.status == FindingStatus.OPEN.value and f.severity_raw in ("critical", "high")
    )
    click.secho("\n  ╭─── CyberT Workspace Telemetry ──────────────────────────────╮", fg="green")
    click.echo(f"  │ Targets  : {len(targets)} total ({verified_t} verified)")
    click.echo(f"  │ Scans    : {len(scans)} recent | Findings: {len(findings)} ({open_crit_high} open crit/high)")
    click.echo(f"  │ Runtime  : {settings.APP_ENV} | strict_verify={settings.STRICT_VERIFY} | docker={settings.in_docker}")
    click.secho("  ╰──────────────────────────────────────────────────────────────╯", fg="green")


def _interactive_hub(ctx: click.Context) -> None:
    _print_banner()
    menu = {
        "1": "Website Security Scan   (Quick / Standard / Deep / Max -> Reports)",
        "2": "Targets & Verification  (List / Add / Authorize / Verify / Revoke)",
        "3": "Scans & Reports         (List / Show / Diff / Retest / Export)",
        "4": "Findings Triage         (List / Details + Fix Snippets / Status)",
        "5": "Code & Secret Scan      (Local Folder / ZIP / Git Repo)",
        "6": "API Security Tests      (Safe Request Replay / Active M4 Suite)",
        "7": "Scheduled Scans         (List / Add Cron / Run Due)",
        "8": "Audit Log               (View Immutable Action Trail)",
        "9": "Doctor & Telemetry      (Environment, Binary Engines & Live Stats)",
        "0": "Exit",
    }

    while True:
        click.echo("")
        for k, desc in menu.items():
            click.echo(f"  [{click.style(k, fg='bright_green', bold=True)}] {desc}")
        choice = _prompt_choice("\nSelect action", list(menu.keys()), default="1")
        if choice == "0":
            click.echo("Goodbye.")
            return

        try:
            if choice == "1":
                _hub_quick_scan(ctx)
            elif choice == "2":
                _hub_targets(ctx)
            elif choice == "3":
                _hub_scans(ctx)
            elif choice == "4":
                _hub_findings(ctx)
            elif choice == "5":
                _hub_code_scan(ctx)
            elif choice == "6":
                _hub_api_test(ctx)
            elif choice == "7":
                _hub_schedules(ctx)
            elif choice == "8":
                ctx.invoke(audit_cmd, target_id=None, scan_id=None, limit=25, as_json=False)
            elif choice == "9":
                _hub_dashboard()
                ctx.invoke(doctor_cmd, as_json=False)
        except (click.ClickException, SystemExit) as exc:
            if isinstance(exc, click.ClickException):
                click.secho(f"\n  [!] {exc.message}", fg="red")
        except click.Abort:
            click.echo("\nCancelled.")
            return


def _hub_quick_scan(ctx: click.Context) -> None:
    click.secho("\n--- Website Security Scan ---", fg="cyan", bold=True)
    click.echo("  Depth modes:")
    click.echo("    quick    : Fast passive recon (local CLI, no Docker)")
    click.echo("    standard : Passive audit (+ nmap/ports, CVEs, crawl, exposed files, live JS — no Docker)")
    click.echo("    deep     : Active scan (+ GET/POST XSS, SQLi error, LFI, HTTP TRACE — no Docker)")
    click.echo("    max      : Maximum suite (automatically activates Docker for M6 sandbox + M4 40-req hammering)")
    url = _prompt_validated("Target URL (https://example.com)", lambda v: validate_url(v))
    depth = _prompt_choice("Scan depth", ["quick", "standard", "deep", "max"], default="standard")
    if depth == "max" and not settings.in_docker:
        click.secho(
            "  [Docker] Maximum Mode will automatically run M6 sandbox & M4 high-burst testing inside an isolated container.",
            fg="cyan",
        )
    default_name = re.sub(r"[^a-zA-Z0-9._-]+", "-", (urlparse(url).hostname or "scan-report")).strip("-") or "scan-report"
    name = _prompt_validated("Report folder name", validate_report_name, default=default_name)

    authorized = click.confirm("Confirm you have explicit client/owner authorization to scan this target?", default=False)
    if not authorized:
        raise click.ClickException("Authorization confirmation is required.")

    auth_note = _prompt_validated(
        "Authorization note (e.g. 'Client call 2026-12-02')",
        lambda v: validate_non_empty(v, "Authorization note", max_len=300),
        default="Client permission confirmed via interactive CLI",
    )
    allow_internal = False
    hostname = (urlparse(url).hostname or "").lower()
    if _is_internal_host(hostname):
        allow_internal = click.confirm("Target is localhost/private IP. Explicitly allow internal probing?", default=False)
        if not allow_internal:
            raise click.ClickException("Internal target scan declined.")

    ctx.invoke(
        scan_cmd,
        url=url,
        depth=depth,
        name=name,
        out_dir=None,
        authorized=True,
        auth_note=auth_note,
        target_id=None,
        verify_method=None,
        strict_verify=False,
        allow_internal=allow_internal,
        sandbox=(depth == "max"),
        rate_limit_burst=None,
        fail_on=None,
        as_json=False,
    )


def _hub_targets(ctx: click.Context) -> None:
    sub = _prompt_choice("Targets action", ["list", "add", "auth-doc", "authorize", "verify", "revoke", "back"], default="list")
    if sub == "back":
        return
    if sub == "list":
        ctx.invoke(targets_list, status_filter=None, as_json=False)
    elif sub == "add":
        name = _prompt_validated("Target label", lambda v: validate_non_empty(v, "Target label", max_len=100, reject_null_words=True))
        domain = _prompt_validated("Domain or IP", validate_domain)
        ports_raw = _prompt_validated("Allowed TCP ports", lambda v: ",".join(str(p) for p in validate_ports(v)), default="80,443")
        allow_internal = click.confirm("Allow RFC-1918/loopback IPs for this target?", default=False)
        ctx.invoke(
            targets_add,
            name=name, domain=domain, ports=ports_raw, hosts=None, ips=None,
            criticality=3, allow_internal=allow_internal, method="dns_txt", as_json=False,
        )
    elif sub == "auth-doc":
        tid = _prompt_validated("Target ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Target ID", max_len=64, reject_null_words=True))
        fpath = _prompt_validated("Authorization envelope (.cauth/.json) or evidence path", lambda v: Path(validate_non_empty(v, "File path", max_len=500, reject_null_words=True)))
        if not fpath.is_file():
            raise click.ClickException(f"File not found: {fpath}")
        ctx.invoke(targets_auth_doc, target_id=tid, file_path=fpath)
    elif sub == "authorize":
        tid = _prompt_validated("Target ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Target ID", max_len=64, reject_null_words=True))
        note = _prompt_validated("Authorization note", lambda v: validate_non_empty(v, "Note", max_len=300, reject_null_words=True))
        ctx.invoke(targets_authorize, target_id=tid, note=note)
    elif sub == "verify":
        tid = _prompt_validated("Target ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Target ID", max_len=64, reject_null_words=True))
        method = _prompt_choice("Method", ["dns_txt", "file_token", "signed_auth"], default="dns_txt")
        ctx.invoke(targets_verify, target_id=tid, method=method, allow_internal=False)
    elif sub == "revoke":
        tid = _prompt_validated("Target ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Target ID", max_len=64, reject_null_words=True))
        reason = _prompt_validated("Revocation reason", lambda v: validate_non_empty(v, "Reason", max_len=300, reject_null_words=True))
        ctx.invoke(targets_revoke, target_id=tid, reason=reason)


def _hub_scans(ctx: click.Context) -> None:
    sub = _prompt_choice("Scans action", ["list", "show", "diff", "retest", "export", "back"], default="list")
    if sub == "back":
        return
    if sub == "list":
        ctx.invoke(scans_list, target_id=None, status_filter=None, as_json=False)
        return
    sid = _prompt_validated("Scan ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Scan ID", max_len=64))
    if sub == "show":
        ctx.invoke(scans_show, scan_id=sid, severity=None, search=None, as_json=False)
    elif sub == "diff":
        ctx.invoke(scans_diff, scan_id=sid, previous=None, as_json=False)
    elif sub == "retest":
        auth = click.confirm("Confirm explicit authorization to retest?", default=False)
        ctx.invoke(scans_retest, scan_id=sid, authorized=auth, allow_internal=False, out_dir=None, fail_on=None, as_json=False)
    elif sub == "export":
        fmt = _prompt_choice("Export format", ["html", "pdf", "sarif", "json"], default="html")
        out_p = _prompt_validated("Output file path", lambda v: Path(validate_non_empty(v, "Output path", max_len=500)))
        ctx.invoke(scans_export, scan_id=sid, fmt=fmt, out_path=out_p)


def _hub_findings(ctx: click.Context) -> None:
    sub = _prompt_choice("Findings action", ["list", "show", "status", "back"], default="list")
    if sub == "back":
        return
    if sub == "list":
        sev = _prompt_choice("Filter severity", ["all", "critical", "high", "medium", "low", "info"], default="all")
        ctx.invoke(findings_list, scan_id=None, severity=(None if sev == "all" else sev), status_filter=None, search=None, as_json=False)
        return
    fid = _prompt_validated("Finding ID (or 8-char prefix)", lambda v: validate_non_empty(v, "Finding ID", max_len=64))
    if sub == "show":
        ctx.invoke(findings_show, finding_id=fid, as_json=False)
    elif sub == "status":
        st = _prompt_choice("New status", ["open", "acknowledged", "accepted", "fixed", "false_positive"], default="false_positive")
        reason = _prompt_validated("Reason", lambda v: validate_non_empty(v, "Reason", max_len=300, reject_null_words=True))
        ctx.invoke(findings_status, finding_id=fid, new_status=st, reason=reason)


def _hub_code_scan(ctx: click.Context) -> None:
    sub = _prompt_choice("Code scan source", ["dir", "zip", "git", "back"], default="dir")
    if sub == "back":
        return
    if sub == "dir":
        p = _prompt_validated("Directory path", lambda v: Path(validate_non_empty(v, "Directory path", max_len=500)))
        if not p.is_dir():
            raise click.ClickException(f"Directory not found: {p}")
        ctx.invoke(code_scan_dir, path=p, name=None, fail_on=None, as_json=False)
    elif sub == "zip":
        p = _prompt_validated("ZIP archive path", lambda v: Path(validate_non_empty(v, "ZIP path", max_len=500)))
        if not p.is_file():
            raise click.ClickException(f"Archive not found: {p}")
        ctx.invoke(code_scan_zip, archive=p, name=None, fail_on=None, as_json=False)
    elif sub == "git":
        u = _prompt_validated("Public HTTP(S) git repository URL", lambda v: validate_url(v))
        ctx.invoke(code_scan_git, git_url=u, name="git-repo", fail_on=None, as_json=False)


def _hub_api_test(ctx: click.Context) -> None:
    sub = _prompt_choice("API test action", ["repeat", "run", "back"], default="repeat")
    if sub == "back":
        return
    if sub == "repeat":
        m = _prompt_choice("HTTP method", ["GET", "POST", "PUT", "DELETE", "HEAD"], default="GET")
        u = _prompt_validated("Target URL", lambda v: validate_url(v))
        ctx.invoke(api_test_repeat, method=m, url=u, target_id=None, headers_raw=(), body=None, allow_internal=False, as_json=False)
    elif sub == "run":
        tid = _prompt_validated("Verified Target ID", lambda v: validate_non_empty(v, "Target ID", max_len=64))
        u = _prompt_validated("Base API URL", lambda v: validate_url(v))
        auth = click.confirm("Confirm authorization for active API fuzzing?", default=False)
        ctx.invoke(api_test_run, target_id=tid, target_url=u, spec=None, rate_limit_url=None, rate_limit_burst=8, authorized=auth, allow_internal=False, fail_on=None, as_json=False)


def _hub_schedules(ctx: click.Context) -> None:
    sub = _prompt_choice("Schedules action", ["list", "add", "run-due", "back"], default="list")
    if sub == "back":
        return
    if sub == "list":
        ctx.invoke(schedules_list, as_json=False)
    elif sub == "add":
        name = _prompt_validated("Schedule name", lambda v: validate_non_empty(v, "Schedule name", max_len=100))
        tid = _prompt_validated("Verified Target ID", lambda v: validate_non_empty(v, "Target ID", max_len=64))
        cron = _prompt_validated("Cron expression (5 fields)", validate_cron, default="0 2 * * *")
        depth = _prompt_choice("Depth", ["quick", "standard", "deep", "max"], default="standard")
        auth = False
        if depth in ("deep", "max"):
            auth = click.confirm("Confirm authorization for active recurring scan?", default=False)
        ctx.invoke(schedules_add, name=name, target_id=tid, cron_expression=cron, depth=depth, modules=None, authorized=auth)
    elif sub == "run-due":
        ctx.invoke(schedules_run_due, allow_internal=False)


# ── 1. Plug-and-play `scan` command ───────────────────────────────────────────

@cli.command("scan")
@click.argument("url")
@click.option("--depth", type=click.Choice(["quick", "standard", "deep", "max"]), default="standard", show_default=True,
              help="quick (recon), standard (passive full), deep (active probes), or max (all 6 engines).")
@click.option("--name", default="scan-report", show_default=True, help="Output folder name under reports/.")
@click.option("--out-dir", default=None, help="Explicit output directory override.")
@click.option("--authorized", is_flag=True, help="Explicitly confirm client/owner authorization to scan this target.")
@click.option("--auth-note", default=None, help="Optional engagement/call note recorded in the audit log.")
@click.option("--target-id", default=None, help="Existing Target UUID (or 8-char prefix).")
@click.option("--verify", "verify_method", type=click.Choice(["dns_txt", "file_token"]), default=None,
              help="Verify domain ownership via DNS TXT or .well-known file before scanning.")
@click.option("--strict-verify", is_flag=True, help="Require DNS TXT, file token, or signed auth doc (no attestation).")
@click.option("--allow-internal", is_flag=True, help="Permit localhost/RFC-1918 targets (metadata always blocked).")
@click.option("--sandbox", is_flag=True, help="Also run M6 sandbox DOM/redirect/script analysis (included in max).")
@click.option("--rate-limit-burst", type=int, default=None,
              help="Override M4 rate-limit burst in max mode (>15 requires Docker `--profile loadtest`).")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None,
              help="Exit with code 2 if findings at or above severity exist.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
def scan_cmd(
    url: str,
    depth: str,
    name: str,
    out_dir: Optional[str],
    authorized: bool,
    auth_note: Optional[str],
    target_id: Optional[str],
    verify_method: Optional[str],
    strict_verify: bool,
    allow_internal: bool,
    sandbox: bool,
    rate_limit_burst: Optional[int],
    fail_on: Optional[str],
    as_json: bool,
) -> None:
    """Scan an authorized target URL and generate HTML, PDF, SARIF, and JSON reports."""
    if not authorized:
        raise click.ClickException("Explicit authorization required: pass --authorized.")
    if (
        rate_limit_burst is not None
        and rate_limit_burst > 15
        and settings.RATE_LIMIT_STRESS_DOCKER_ONLY
        and not settings.in_docker
        and depth != "max"
    ):
        raise click.ClickException(
            "High-volume rate-limit hammering (burst > 15) is restricted to `--depth max` "
            "(auto-activates Docker) or CyberT Docker containers (`docker compose --profile loadtest`)."
        )

    try:
        clean_url = validate_url(url)
        safe_folder = validate_report_name(name)
        clean_note = (
            validate_non_empty(auth_note, "--auth-note", max_len=300)
            if auth_note is not None
            else "Operator confirmed explicit authorization via CLI"
        )
        if out_dir is not None:
            validate_non_empty(out_dir, "--out-dir", max_len=500)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    parsed = urlparse(clean_url)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_internal = _is_internal_host(hostname)
    internal_policy = allow_internal or settings.ALLOW_INTERNAL_TARGETS

    if is_internal and not internal_policy:
        raise click.ClickException(
            f"Internal/loopback target {hostname!r} blocked by default. "
            "Pass --allow-internal (or set ALLOW_INTERNAL_TARGETS=true) if authorized."
        )

    enforce_strict = strict_verify or settings.STRICT_VERIFY

    if not as_json:
        _print_banner()
        click.echo(f"  Target : {sanitize_terminal_text(clean_url, max_len=90)}")
        click.echo(f"  Depth  : {depth} | Report Folder: {safe_folder}\n")

    async def _exec():
        if (
            depth == "max"
            and rate_limit_burst is not None
            and rate_limit_burst > 15
            and settings.RATE_LIMIT_STRESS_DOCKER_ONLY
            and not settings.in_docker
        ):
            if is_loopback_target(clean_url):
                raise click.ClickException(
                    "High-burst (>15) testing against localhost targets must be invoked inside "
                    "`docker compose --profile loadtest run --rm loadtest`."
                )
            ready, reason = await check_docker_ready()
            if not ready:
                raise click.ClickException(
                    f"High-burst rate-limit hammering (burst={rate_limit_burst} > 15) requires Docker daemon running ({reason})."
                )
        await init_db()
        async with AsyncSessionFactory() as db:
            target: Optional[Target] = None
            if target_id:
                target = await _resolve_by_prefix(db, Target, target_id, "Target")
            else:
                res = await db.execute(
                    select(Target).where(
                        Target.domain == hostname,
                        Target.status == TargetStatus.VERIFIED.value,
                    )
                )
                target = res.scalars().first()

            if target is None:
                pending = await db.execute(
                    select(Target).where(
                        Target.domain == hostname,
                        Target.status.in_([TargetStatus.UNVERIFIED.value, TargetStatus.PENDING.value]),
                    )
                )
                target = pending.scalars().first()
                if target is None:
                    allowed_ports = {80, 443, port}
                    if depth in ("standard", "deep", "max"):
                        allowed_ports.update(TOP_PORTS)
                    target = Target(
                        name=f"{hostname}:{port}",
                        domain=hostname,
                        allowed_hosts=[hostname],
                        allowed_ips=[hostname] if _is_ip(hostname) else [],
                        allowed_ports=sorted(allowed_ports),
                        allow_internal=bool(is_internal and internal_policy),
                        status=TargetStatus.UNVERIFIED.value,
                        verification_method=verify_method or VerificationMethod.DNS_TXT.value,
                    )
                    db.add(target)
                    await db.flush()
                    target.verification_token = generate_verification_token(str(target.id))
                    await db.commit()
                    await db.refresh(target)

            if depth in ("standard", "deep", "max") and not target_id:
                merged_ports = set(target.allowed_ports or [80, 443, port])
                merged_ports.add(port)
                merged_ports.update(TOP_PORTS)
                target.allowed_ports = sorted(merged_ports)

            deny_reason = enforce_target_ready_for_scan(target)
            if deny_reason:
                if target.status == TargetStatus.REVOKED.value:
                    raise click.ClickException("Target verification has been revoked.")

                if verify_method in ("dns_txt", "file_token"):
                    method = VerificationMethod(verify_method)
                    v_scope = ScopeAllowlist(
                        allowed_hosts=target.allowed_hosts or [hostname],
                        allowed_ips=target.allowed_ips or [],
                        allowed_ports=set(target.allowed_ports or [80, 443, port]),
                        allow_internal=bool(target.allow_internal and internal_policy),
                    )
                    ver = await verify_ownership(
                        target_id=str(target.id),
                        domain=target.domain,
                        method=method,
                        scope=v_scope,
                        token=target.verification_token,
                    )
                    if ver == VerificationStatus.VERIFIED:
                        now = datetime.now(timezone.utc)
                        target.status = TargetStatus.VERIFIED.value
                        target.verified_at = now
                        target.verification_expires_at = now + timedelta(days=30)
                        target.verification_method = method.value
                        db.add(AuditLog(
                            target_id=target.id,
                            action="target.verified",
                            actor=_actor_name(),
                            details={"method": method.value, "domain": target.domain, "via": "cli_scan"},
                        ))
                        await db.flush()

                if not target.is_verified and not enforce_strict:
                    now = datetime.now(timezone.utc)
                    target.status = TargetStatus.VERIFIED.value
                    target.verified_at = now
                    target.verification_expires_at = now + timedelta(days=7)
                    target.crypto_verified = False
                    target.verification_method = VerificationMethod.OPERATOR_ATTESTATION.value
                    target.allow_internal = bool(target.allow_internal or (is_internal and internal_policy))
                    db.add(AuditLog(
                        target_id=target.id,
                        action="target.attested_cli",
                        actor=_actor_name(),
                        details={"domain": target.domain, "note": clean_note},
                    ))
                    await db.flush()

                if not target.is_verified:
                    await db.commit()
                    click.secho(
                        f"\n[403] Strict ownership verification required for {hostname!r}.",
                        fg="red", bold=True, err=True,
                    )
                    click.echo(f"  Target ID          : {target.id}", err=True)
                    click.echo(f"  Verification Token : {target.verification_token}", err=True)
                    click.echo("  Verify using one of:", err=True)
                    click.echo(f"    1. DNS TXT   : _cybert-verify.{target.domain} TXT \"{target.verification_token}\"", err=True)
                    click.echo(f"       then run  : cybert targets verify {str(target.id)[:8]} --method dns_txt", err=True)
                    click.echo(f"    2. HTTP file : https://{target.domain}/.well-known/cybert-verify.txt", err=True)
                    click.echo(f"       then run  : cybert targets verify {str(target.id)[:8]} --method file_token", err=True)
                    click.echo(f"    3. Crypto    : cybert targets auth-doc {str(target.id)[:8]} /path/to/signed_auth.cauth", err=True)
                    raise SystemExit(3)

            modules, mode = resolve_depth_plan(depth, include_sandbox=sandbox)

            dest = Path(out_dir) if out_dir else (Path(settings.REPORTS_DIR) / safe_folder)
            return target, *(await _execute_scan_pipeline(
                db,
                target=target,
                url=clean_url,
                depth=depth,
                modules=modules,
                mode=mode,
                output_dir=dest,
                active_confirmed=(mode == ScanMode.ACTIVE.value and authorized),
                allow_internal=internal_policy,
                rate_limit_burst=rate_limit_burst,
                show_progress=not as_json,
            ))

    target_obj, scan_obj, findings, bundle, elapsed = _run(_exec())

    if as_json:
        click.echo(json.dumps({
            "scan_id": str(scan_obj.id),
            "target_id": str(scan_obj.target_id),
            "status": scan_obj.status,
            "mode": scan_obj.mode,
            "depth": depth,
            "module_results": scan_obj.module_results,
            "elapsed_secs": round(elapsed, 2),
            "finding_count": len(findings),
            "critical_count": scan_obj.critical_count,
            "high_count": scan_obj.high_count,
            "reports": bundle,
            "findings": [_finding_to_dict(f) for f in findings],
        }, indent=2))
    else:
        _print_executive_summary(scan_obj, target_obj, clean_url, depth, findings, elapsed)
        _render_module_telemetry(scan_obj.module_results)
        _render_severity_bars(findings)
        _render_owasp_summary(findings)
        _print_findings_table(findings)
        click.secho("\n  Reports Written", bold=True)
        click.echo(f"    HTML  : {Path(bundle['html_path']).resolve()}")
        click.echo(f"    PDF   : {Path(bundle['pdf_path']).resolve()}")
        click.echo(f"    SARIF : {Path(bundle['sarif_path']).resolve()}")
        click.echo(f"    JSON  : {Path(bundle['json_path']).resolve()}")
        if findings:
            top_id = str(sorted(findings, key=lambda x: x.risk_score or 0.0, reverse=True)[0].id)[:8]
            click.secho("\n  Next Actions", bold=True)
            click.echo(f"    Inspect top finding : ./cybert findings show {top_id}")
            click.echo(f"    Mark false positive : ./cybert findings status {top_id} false_positive --reason \"Accepted\"")
            click.echo(f"    Retest & diff later : ./cybert scans retest {str(scan_obj.id)[:8]} --authorized")

    if _threshold_breached(findings, fail_on):
        raise SystemExit(2)


# ── 2. `targets` group ────────────────────────────────────────────────────────

@cli.group("targets")
def targets_grp() -> None:
    """Manage scan targets and ownership verification."""


@targets_grp.command("list")
@click.option("--status", "status_filter", type=click.Choice(["unverified", "pending", "verified", "expired", "revoked"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def targets_list(status_filter: Optional[str], as_json: bool) -> None:
    """List registered targets."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            stmt = select(Target).order_by(Target.created_at.desc())
            if status_filter:
                stmt = stmt.where(Target.status == status_filter)
            return (await db.execute(stmt)).scalars().all()

    items = _run(_exec())
    if as_json:
        click.echo(json.dumps([
            {
                "id": str(t.id), "name": t.name, "domain": t.domain, "status": t.status,
                "method": t.verification_method, "token": t.verification_token,
                "crypto_verified": bool(t.crypto_verified),
                "verified_at": str(t.verified_at) if t.verified_at else None,
                "verification_expires_at": str(t.verification_expires_at) if t.verification_expires_at else None,
                "allow_internal": t.allow_internal, "ports": t.allowed_ports,
            }
            for t in items
        ], indent=2))
        return

    if not items:
        click.echo("No targets registered. Add one with `cybert targets add <name> <domain>`.")
        return
    click.echo(f"{'ID':<10} {'STATUS':<13} {'METHOD':<22} {'DOMAIN':<26} {'NAME'}")
    click.echo("-" * 92)
    for t in items:
        st_color = "bright_green" if t.status == "verified" else ("red" if t.status in ("revoked", "expired") else "yellow")
        st_text = click.style(f"{t.status:<13}", fg=st_color)
        click.echo(
            f"{str(t.id)[:8]:<10} {st_text} "
            f"{sanitize_terminal_text(t.verification_method or '-', max_len=21):<22} "
            f"{sanitize_terminal_text(t.domain, max_len=25):<26} "
            f"{sanitize_terminal_text(t.name, max_len=30)}"
        )


@targets_grp.command("add")
@click.argument("name")
@click.argument("domain")
@click.option("--ports", default="80,443", show_default=True, help="Comma-separated allowed ports.")
@click.option("--hosts", default=None, help="Comma-separated allowed hostnames (default: domain).")
@click.option("--ips", default=None, help="Comma-separated allowed CIDRs/IPs.")
@click.option("--criticality", type=click.IntRange(1, 5), default=3, show_default=True)
@click.option("--allow-internal", is_flag=True, help="Allow RFC-1918/loopback IPs (metadata always blocked).")
@click.option("--method", type=click.Choice(["dns_txt", "file_token", "signed_auth"]), default="dns_txt")
@click.option("--json", "as_json", is_flag=True)
def targets_add(
    name: str,
    domain: str,
    ports: str,
    hosts: Optional[str],
    ips: Optional[str],
    criticality: int,
    allow_internal: bool,
    method: str,
    as_json: bool,
) -> None:
    """Register a new target (starts unverified)."""
    try:
        clean_name = validate_non_empty(name, "Target name", max_len=255, reject_null_words=True)
        clean_domain = validate_domain(domain, allow_wildcard=False)
        parsed_ports = validate_ports(ports)
        if hosts is not None:
            raw_hosts = [h.strip() for h in hosts.split(",") if h.strip()]
            if not raw_hosts:
                raise ValidationError("--hosts cannot be empty.")
            parsed_hosts = [validate_domain(h) for h in raw_hosts]
        else:
            parsed_hosts = [clean_domain]

        parsed_ips: List[str] = []
        if ips is not None:
            for ip_raw in [i.strip() for i in ips.split(",") if i.strip()]:
                try:
                    ipaddress.ip_network(ip_raw, strict=False)
                except ValueError as exc:
                    raise ValidationError(f"Invalid IP/CIDR {ip_raw!r}: {exc}") from exc
                parsed_ips.append(ip_raw)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            target = Target(
                name=clean_name,
                domain=clean_domain,
                allowed_hosts=parsed_hosts,
                allowed_ips=parsed_ips,
                allowed_ports=parsed_ports,
                allow_internal=allow_internal,
                asset_criticality=criticality,
                verification_method=method,
                status=TargetStatus.UNVERIFIED.value,
            )
            db.add(target)
            await db.flush()
            target.verification_token = generate_verification_token(str(target.id))
            db.add(AuditLog(
                target_id=target.id,
                action="target.created",
                actor=_actor_name(),
                details={"domain": target.domain, "allow_internal": allow_internal},
            ))
            await db.commit()
            await db.refresh(target)
            return target

    t = _run(_exec())
    if as_json:
        click.echo(json.dumps({
            "id": str(t.id), "domain": t.domain, "status": t.status,
            "verification_token": t.verification_token,
        }, indent=2))
    else:
        click.secho(f"Target created: {t.id}", fg="bright_green")
        click.echo(f"Status : {t.status}")
        click.echo(f"Token  : {t.verification_token}")
        click.echo(f"Next   : cybert targets authorize {str(t.id)[:8]} --note \"Client approved\"")
        click.echo(f"   or  : cybert targets verify {str(t.id)[:8]} --method {method}")


@targets_grp.command("show")
@click.argument("target_id")
@click.option("--json", "as_json", is_flag=True)
def targets_show(target_id: str, as_json: bool) -> None:
    """Show details and verification token for a target."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            return await _resolve_by_prefix(db, Target, target_id, "Target")

    t = _run(_exec())
    data = {
        "id": str(t.id), "name": t.name, "domain": t.domain, "status": t.status,
        "verification_method": t.verification_method, "verification_token": t.verification_token,
        "crypto_verified": bool(t.crypto_verified),
        "verified_at": str(t.verified_at) if t.verified_at else None,
        "verification_expires_at": str(t.verification_expires_at) if t.verification_expires_at else None,
        "allowed_hosts": t.allowed_hosts, "allowed_ips": t.allowed_ips,
        "allowed_ports": t.allowed_ports, "allow_internal": t.allow_internal,
        "asset_criticality": t.asset_criticality, "auth_document_ref": t.auth_document_ref,
    }
    if as_json:
        click.echo(json.dumps(data, indent=2))
    else:
        for k, v in data.items():
            click.echo(f"{k:<24}: {sanitize_terminal_text(str(v), max_len=120)}")


@targets_grp.command("verify")
@click.argument("target_id")
@click.option("--method", type=click.Choice(["dns_txt", "file_token", "signed_auth"]), required=True)
@click.option("--allow-internal", is_flag=True)
def targets_verify(target_id: str, method: str, allow_internal: bool) -> None:
    """Trigger ownership verification (DNS TXT, .well-known file token, or crypto signed_auth)."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            if t.status == TargetStatus.REVOKED.value:
                raise click.ClickException("Target verification has been revoked.")
            if t.is_verified:
                return t, True
            vm = VerificationMethod(method)
            scope = ScopeAllowlist(
                allowed_hosts=t.allowed_hosts or [t.domain],
                allowed_ips=t.allowed_ips or [],
                allowed_ports=set(t.allowed_ports or [80, 443]),
                allow_internal=bool(t.allow_internal and (allow_internal or settings.ALLOW_INTERNAL_TARGETS)),
            )
            res = await verify_ownership(
                target_id=str(t.id),
                domain=t.domain,
                method=vm,
                scope=scope,
                token=t.verification_token,
                crypto_verified=bool(t.crypto_verified),
            )
            if res != VerificationStatus.VERIFIED:
                t.status = TargetStatus.PENDING.value
                await db.commit()
                return t, False
            now = datetime.now(timezone.utc)
            t.status = TargetStatus.VERIFIED.value
            t.verified_at = now
            if t.verification_expires_at is None:
                t.verification_expires_at = now + timedelta(days=30)
            t.verification_method = vm.value
            db.add(AuditLog(
                target_id=t.id,
                action="target.verified",
                actor=_actor_name(),
                details={"method": vm.value, "domain": t.domain},
            ))
            await db.commit()
            return t, True

    t, ok = _run(_exec())
    if not ok:
        raise click.ClickException(
            f"Verification failed via {method}. Publish token {t.verification_token!r} "
            f"or upload a cryptographically signed .cauth/.json envelope via `cybert targets auth-doc`."
        )
    click.secho(f"Target {t.domain} ({t.id}) verified via {method}.", fg="bright_green")


@targets_grp.command("auth-doc")
@click.argument("target_id")
@click.argument("file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def targets_auth_doc(target_id: str, file_path: Path) -> None:
    """
    Upload signed authorization envelope (.json/.cauth for Ed25519 verification)
    or review-only evidence (.pdf/.png/.jpg stored in pending state).
    """
    ext = file_path.suffix.lower()
    if ext not in _SIGNED_ENVELOPE_EXTS and ext not in _REVIEW_EVIDENCE_EXTS:
        raise click.ClickException(
            f"Unsupported extension {ext!r}. Allowed: {sorted(_SIGNED_ENVELOPE_EXTS | _REVIEW_EVIDENCE_EXTS)}"
        )
    content = file_path.read_bytes()
    if not content:
        raise click.ClickException("Authorization document must not be empty.")
    if len(content) > _MAX_AUTH_DOC_BYTES:
        raise click.ClickException(f"Authorization document exceeds {_MAX_AUTH_DOC_BYTES} bytes limit.")

    digest = hashlib.sha256(content).hexdigest()

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            if t.status == TargetStatus.REVOKED.value:
                raise click.ClickException("Target verification has been revoked.")

            key = f"auth-docs/{t.id}/{uuid.uuid4().hex[:8]}_{file_path.stem[:40]}{ext}"
            if ext in _SIGNED_ENVELOPE_EXTS:
                signers = load_trusted_disk_signers()
                db_signers = (
                    await db.execute(
                        select(TrustedSignerKey).where(
                            TrustedSignerKey.is_active.is_(True),
                            TrustedSignerKey.revoked_at.is_(None),
                        )
                    )
                ).scalars().all()
                for s in db_signers:
                    signers[s.key_id] = s.public_key_pem

                try:
                    res = verify_signed_authorization_bytes(
                        content,
                        expected_domain=t.domain,
                        expected_target_id=str(t.id),
                        expected_hosts=t.allowed_hosts or [t.domain],
                        public_keys_by_id=signers,
                    )
                except SignedAuthError as exc:
                    db.add(AuditLog(
                        target_id=t.id,
                        action="target.signed_auth_rejected",
                        actor=_actor_name(),
                        status="denied",
                        details={"reason": str(exc), "sha256": digest},
                    ))
                    await db.commit()
                    raise click.ClickException(f"Signed authorization rejected: {exc}")

                ref = storage_service.put_bytes(key, content, content_type="application/json")
                t.status = TargetStatus.VERIFIED.value
                t.verified_at = datetime.now(timezone.utc)
                t.verification_expires_at = res.expires_at
                t.verification_method = VerificationMethod.SIGNED_AUTH.value
                t.crypto_verified = True
                t.auth_document_ref = ref
                t.verification_evidence = {
                    "key_id": res.key_id,
                    "issuer": res.issuer,
                    "sha256": res.sha256,
                    "expires_at": res.expires_at.isoformat(),
                }
                db.add(AuditLog(
                    target_id=t.id,
                    action="target.verified_signed_auth",
                    actor=_actor_name(),
                    details={"key_id": res.key_id, "sha256": digest, "storage_ref": ref},
                ))
                await db.commit()
                return t, ref, True

            if not validate_evidence_magic_bytes(content, ext):
                raise click.ClickException(f"Uploaded file content does not match {ext} magic bytes.")

            ref = storage_service.put_bytes(key, content)
            t.status = TargetStatus.PENDING.value
            t.crypto_verified = False
            t.auth_document_ref = ref
            t.verification_evidence = {"evidence_file": file_path.name, "sha256": digest, "review_required": True}
            db.add(AuditLog(
                target_id=t.id,
                action="target.auth_evidence_uploaded",
                actor=_actor_name(),
                details={"file": file_path.name, "sha256": digest, "status": "pending"},
            ))
            await db.commit()
            return t, ref, False

    t, ref, verified = _run(_exec())
    if verified:
        click.secho(
            f"Cryptographic signed auth verified ({ref}, sha256={digest[:16]}...). Target {t.domain} verified.",
            fg="bright_green",
        )
    else:
        click.secho(
            f"Evidence stored ({ref}, sha256={digest[:16]}...) with status=pending. "
            "Upload a cryptographically signed .cauth/.json envelope or use DNS/file verification to verify.",
            fg="yellow",
        )


@targets_grp.command("authorize")
@click.argument("target_id")
@click.option("--note", required=True, help="Engagement reference or client approval note (e.g. 'Client approved on call').")
def targets_authorize(target_id: str, note: str) -> None:
    """Record non-strict operator attestation of client authorization (blocked when STRICT_VERIFY=true)."""
    if settings.STRICT_VERIFY:
        raise click.ClickException(
            "Operator attestation is disabled in STRICT_VERIFY mode; "
            "use DNS TXT, .well-known token, or Ed25519 signed authorization (.cauth)."
        )
    try:
        clean_note = validate_non_empty(note, "--note", max_len=300, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            if t.status == TargetStatus.REVOKED.value:
                raise click.ClickException("Target verification has been revoked.")
            now = datetime.now(timezone.utc)
            t.status = TargetStatus.VERIFIED.value
            t.verified_at = now
            t.verification_expires_at = now + timedelta(days=7)
            t.crypto_verified = False
            t.verification_method = VerificationMethod.OPERATOR_ATTESTATION.value
            db.add(AuditLog(
                target_id=t.id,
                action="target.attested_cli",
                actor=_actor_name(),
                details={"domain": t.domain, "note": clean_note},
            ))
            await db.commit()
            return t

    t = _run(_exec())
    click.secho(
        f"Target {t.domain} ({t.id}) marked verified via operator_attestation (non-cryptographic, expires in 7d).",
        fg="yellow",
    )


@targets_grp.command("revoke")
@click.argument("target_id")
@click.option("--reason", required=True, help="Reason for revoking verification.")
def targets_revoke(target_id: str, reason: str) -> None:
    """Revoke verification for a target so further scans are blocked."""
    try:
        clean_reason = validate_non_empty(reason, "--reason", max_len=300, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            t.status = TargetStatus.REVOKED.value
            t.verification_expires_at = datetime.now(timezone.utc)
            db.add(AuditLog(
                target_id=t.id,
                action="target.revoked",
                actor=_actor_name(),
                details={"domain": t.domain, "reason": clean_reason},
            ))
            await db.commit()
            return t

    t = _run(_exec())
    click.secho(f"Target {t.domain} ({t.id}) revoked.", fg="red")


@targets_grp.command("delete")
@click.argument("target_id")
@click.option("--yes", is_flag=True, help="Skip confirmation prompt.")
def targets_delete(target_id: str, yes: bool) -> None:
    """Delete a target and its associated scans/findings."""
    if not yes and not click.confirm(f"Delete target {target_id} and all its scans?", default=False):
        return

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            await db.delete(t)
            await db.commit()
            return t.domain

    domain = _run(_exec())
    click.echo(f"Deleted target {domain}.")


# ── 3. `scans` group ──────────────────────────────────────────────────────────

@cli.group("scans")
def scans_grp() -> None:
    """Inspect scans, compare diffs, retest, and export reports."""


@scans_grp.command("list")
@click.option("--target-id", default=None)
@click.option("--status", "status_filter", default=None)
@click.option("--json", "as_json", is_flag=True)
def scans_list(target_id: Optional[str], status_filter: Optional[str], as_json: bool) -> None:
    """List past scans."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            stmt = select(Scan).order_by(Scan.queued_at.desc())
            if target_id:
                t = await _resolve_by_prefix(db, Target, target_id, "Target")
                stmt = stmt.where(Scan.target_id == t.id)
            if status_filter:
                stmt = stmt.where(Scan.status == status_filter)
            return (await db.execute(stmt)).scalars().all()

    items = _run(_exec())
    if as_json:
        click.echo(json.dumps([
            {
                "id": str(s.id), "target_id": str(s.target_id), "mode": s.mode,
                "modules": s.modules, "status": s.status,
                "finding_count": s.finding_count, "critical_count": s.critical_count,
                "high_count": s.high_count, "queued_at": str(s.queued_at),
            }
            for s in items
        ], indent=2))
        return
    if not items:
        click.echo("No scans recorded.")
        return
    click.echo(f"{'ID':<10} {'STATUS':<11} {'MODE':<8} {'CRIT/HIGH/TOT':<15} {'MODULES'}")
    click.echo("-" * 75)
    for s in items:
        counts = f"{s.critical_count}/{s.high_count}/{s.finding_count}"
        click.echo(f"{str(s.id)[:8]:<10} {s.status:<11} {s.mode:<8} {counts:<15} {','.join(s.modules or [])}")


@scans_grp.command("show")
@click.argument("scan_id")
@click.option("--severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default=None)
@click.option("--search", default=None)
@click.option("--json", "as_json", is_flag=True)
def scans_show(scan_id: str, severity: Optional[str], search: Optional[str], as_json: bool) -> None:
    """Show scan summary, severity chart, and findings."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            s = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
            t = await db.get(Target, s.target_id)
            stmt = select(Finding).where(Finding.scan_id == s.id).order_by(Finding.risk_score.desc())
            findings = (await db.execute(stmt)).scalars().all()
            return s, t, findings

    s, t, findings = _run(_exec())
    if severity:
        findings = [f for f in findings if f.severity_raw.lower() == severity.lower()]
    if search:
        q = search.strip().lower()
        findings = [
            f for f in findings
            if q in f.title.lower() or q in f.category.lower() or q in (f.url or "").lower()
        ]

    if as_json:
        click.echo(json.dumps({
            "scan_id": str(s.id),
            "target": t.domain if t else None,
            "mode": s.mode,
            "status": s.status,
            "findings": [_finding_to_dict(f) for f in findings],
        }, indent=2))
        return

    click.secho(f"Scan {s.id}", bold=True)
    click.echo(f"Target  : {sanitize_terminal_text(t.name if t else str(s.target_id))} ({sanitize_terminal_text(t.domain if t else '-')})")
    click.echo(f"Status  : {s.status} | Mode: {s.mode} | Modules: {', '.join(s.modules or [])}")
    _render_module_telemetry(s.module_results)
    _render_severity_bars(findings)
    _render_owasp_summary(findings)
    _print_findings_table(findings)


@scans_grp.command("retest")
@click.argument("scan_id")
@click.option("--authorized", is_flag=True, help="Required if original scan used active mode.")
@click.option("--allow-internal", is_flag=True)
@click.option("--out-dir", default=None)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def scans_retest(
    scan_id: str,
    authorized: bool,
    allow_internal: bool,
    out_dir: Optional[str],
    fail_on: Optional[str],
    as_json: bool,
) -> None:
    """Clone an existing scan, run it immediately, and diff against the original."""
    if out_dir is not None:
        try:
            validate_non_empty(out_dir, "--out-dir", max_len=500)
        except ValidationError as exc:
            raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            orig = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
            target = await db.get(Target, orig.target_id)
            if not target:
                raise click.ClickException("Target is missing.")
            deny_reason = enforce_target_ready_for_scan(target)
            if deny_reason:
                await db.commit()
                raise click.ClickException(deny_reason)
            url = (orig.config or {}).get("target_url") or f"https://{target.domain}"
            depth = (orig.config or {}).get("depth", "standard")
            folder = validate_report_name(f"retest-{str(orig.id)[:8]}")
            dest = Path(out_dir) if out_dir else (Path(settings.REPORTS_DIR) / folder)
            new_scan, new_findings, bundle, _ = await _execute_scan_pipeline(
                db,
                target=target,
                url=url,
                depth=depth,
                modules=list(orig.modules or ["recon"]),
                mode=orig.mode,
                output_dir=dest,
                active_confirmed=(orig.mode != ScanMode.ACTIVE.value or authorized),
                allow_internal=allow_internal,
                previous_scan_id=orig.id,
                show_progress=not as_json,
            )
            prev_findings = (await db.execute(select(Finding).where(Finding.scan_id == orig.id))).scalars().all()
            diff = diff_findings(list(prev_findings), list(new_findings))
            return orig, new_scan, new_findings, bundle, diff

    orig, new_scan, new_findings, bundle, diff = _run(_exec())
    if as_json:
        click.echo(json.dumps({
            "scan_id": str(new_scan.id),
            "previous_scan_id": str(orig.id),
            "reports": bundle,
            "diff": diff,
        }, indent=2))
    else:
        click.secho(f"\nRetest {new_scan.id} complete (previous: {str(orig.id)[:8]})", fg="green", bold=True)
        click.echo(f"  New      : {diff['new_count']}")
        click.echo(f"  Resolved : {diff['resolved_count']}")
        click.echo(f"  Unchanged: {diff['unchanged_count']}")
        click.echo(f"  HTML     : {Path(bundle['html_path']).resolve()}")

    if _threshold_breached(new_findings, fail_on):
        raise SystemExit(2)


@scans_grp.command("diff")
@click.argument("scan_id")
@click.option("--previous", default=None, help="Previous scan ID (defaults to linked previous scan).")
@click.option("--json", "as_json", is_flag=True)
def scans_diff(scan_id: str, previous: Optional[str], as_json: bool) -> None:
    """Compare findings & ports between two scans."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            curr = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
            if previous:
                prev = await _resolve_by_prefix(db, Scan, previous, "Previous Scan")
            elif curr.previous_scan_id:
                prev = await db.get(Scan, curr.previous_scan_id)
            else:
                stmt = (
                    select(Scan)
                    .where(Scan.target_id == curr.target_id, Scan.id != curr.id, Scan.queued_at <= curr.queued_at)
                    .order_by(Scan.queued_at.desc())
                    .limit(1)
                )
                prev = (await db.execute(stmt)).scalar_one_or_none()
            if not prev:
                raise click.ClickException("No previous scan found to diff against.")
            curr_f = (await db.execute(select(Finding).where(Finding.scan_id == curr.id))).scalars().all()
            prev_f = (await db.execute(select(Finding).where(Finding.scan_id == prev.id))).scalars().all()
            return curr, prev, diff_findings(list(prev_f), list(curr_f))

    curr, prev, diff = _run(_exec())
    if as_json:
        click.echo(json.dumps({"scan_id": str(curr.id), "previous_scan_id": str(prev.id), **diff}, indent=2))
        return
    click.echo(f"Diff: {str(curr.id)[:8]} vs {str(prev.id)[:8]}")
    click.secho(f"  + New findings      : {diff['new_count']}", fg="red")
    click.secho(f"  - Resolved findings : {diff['resolved_count']}", fg="green")
    click.echo(f"  = Unchanged         : {diff['unchanged_count']}")
    click.echo(f"  Ports opened/closed : {diff['new_ports']} / {diff['closed_ports']}")


@scans_grp.command("export")
@click.argument("scan_id")
@click.option("--format", "fmt", type=click.Choice(["html", "pdf", "sarif", "json"]), required=True)
@click.option("--out", "out_path", type=click.Path(dir_okay=False, path_type=Path), default=None)
def scans_export(scan_id: str, fmt: str, out_path: Optional[Path]) -> None:
    """Export a scan report in HTML, PDF, SARIF v2.1.0, or JSON format."""
    if out_path is not None:
        try:
            validate_non_empty(str(out_path), "--out", max_len=500)
        except ValidationError as exc:
            raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            s = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
            t = await db.get(Target, s.target_id)
            findings = (await db.execute(select(Finding).where(Finding.scan_id == s.id))).scalars().all()
            return s, t, findings

    s, t, findings = _run(_exec())
    target_url = (s.config or {}).get("target_url") or (f"https://{t.domain}" if t else "")
    depth = (s.config or {}).get("depth", "standard")
    target_name = t.name if t else str(s.target_id)

    if fmt == "html":
        payload: bytes = render_html_report(
            target_name=target_name, target_url=target_url, scan_id=str(s.id),
            mode=s.mode, depth=depth, findings=findings,
            scan_status=s.status, module_results=s.module_results,
            error_message=s.error_message,
            verification_method=t.verification_method if t else None,
        ).encode("utf-8")
    elif fmt == "pdf":
        payload = render_pdf_report(
            target_name=target_name, target_url=target_url, scan_id=str(s.id),
            mode=s.mode, depth=depth, findings=findings,
            scan_status=s.status, module_results=s.module_results,
            error_message=s.error_message,
            verification_method=t.verification_method if t else None,
        )
    elif fmt == "sarif":
        payload = json.dumps(
            render_sarif_report(target_url=target_url, findings=findings, scan_status=s.status),
            indent=2,
        ).encode("utf-8")
    else:
        payload = json.dumps([_finding_to_dict(f) for f in findings], indent=2).encode("utf-8")

    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
        click.echo(f"Exported {fmt.upper()} to {out_path.resolve()}")
    elif fmt == "pdf":
        raise click.ClickException("Specify --out <file.pdf> when exporting binary PDF.")
    else:
        click.echo(payload.decode("utf-8"))


# ── 4. `findings` group ───────────────────────────────────────────────────────

@cli.group("findings")
def findings_grp() -> None:
    """Inspect findings, evidence, remediation snippets, and false positives."""


@findings_grp.command("list")
@click.option("--scan-id", default=None)
@click.option("--severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default=None)
@click.option("--status", "status_filter", type=click.Choice(["open", "acknowledged", "accepted", "fixed", "false_positive"]), default=None)
@click.option("--search", default=None)
@click.option("--json", "as_json", is_flag=True)
def findings_list(
    scan_id: Optional[str],
    severity: Optional[str],
    status_filter: Optional[str],
    search: Optional[str],
    as_json: bool,
) -> None:
    """List findings across scans or for a specific scan."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            stmt = select(Finding).order_by(Finding.risk_score.desc())
            if scan_id:
                s = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
                stmt = stmt.where(Finding.scan_id == s.id)
            if severity:
                stmt = stmt.where(Finding.severity_raw == severity.lower())
            if status_filter:
                stmt = stmt.where(Finding.status == status_filter)
            return (await db.execute(stmt)).scalars().all()

    items = _run(_exec())
    if search:
        q = search.strip().lower()
        items = [f for f in items if q in f.title.lower() or q in f.category.lower() or q in (f.url or "").lower()]

    if as_json:
        click.echo(json.dumps([_finding_to_dict(f) for f in items], indent=2))
    else:
        _print_findings_table(items)


@findings_grp.command("show")
@click.argument("finding_id")
@click.option("--json", "as_json", is_flag=True)
def findings_show(finding_id: str, as_json: bool) -> None:
    """Display complete finding details, evidence, and remediation snippets."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            f = await _resolve_by_prefix(db, Finding, finding_id, "Finding")
            evs = (await db.execute(select(Evidence).where(Evidence.finding_id == f.id))).scalars().all()
            return f, evs

    f, evs = _run(_exec())
    rem = get_remediation(f.category)

    if as_json:
        click.echo(json.dumps({
            **_finding_to_dict(f),
            "false_positive_reason": f.false_positive_reason,
            "evidence": [
                {"type": e.evidence_type, "request": e.request_data, "response": e.response_excerpt, "redacted": e.redacted}
                for e in evs
            ],
            "remediation_library": rem,
        }, indent=2))
        return

    click.secho(f"\n[{f.severity_raw.upper()}] {sanitize_terminal_text(f.title, max_len=160)}",
                fg=_SEV_COLOR.get(f.severity_raw, "white"), bold=True)
    click.echo(f"ID         : {f.id}")
    reason_suffix = f" ({sanitize_terminal_text(f.false_positive_reason)})" if f.false_positive_reason else ""
    click.echo(f"Status     : {f.status}{reason_suffix}")
    click.echo(f"Risk Score : {f.risk_score}  | Confirmed: {f.confirmed} | KEV: {f.kev_listed}")
    click.echo(f"Category   : {sanitize_terminal_text(f.category)} | Module: {f.module} ({f.source_tool or 'builtin'})")
    click.echo(f"OWASP      : {f.owasp_top10 or '-'} | CWE: {f.cwe_ids} | CVE: {f.cve_ids}")
    click.echo(f"ASVS       : {f.asvs_refs} | NIST: {f.nist_controls}")
    if f.url or f.param or f.port or f.file_path:
        click.echo(
            f"Location   : url={sanitize_terminal_text(f.url, max_len=140)} "
            f"param={sanitize_terminal_text(f.param, max_len=60)} port={f.port} "
            f"file={sanitize_terminal_text(f.file_path, max_len=100)}:{f.line_number}"
        )
    if f.remediation_summary:
        click.echo(f"\nRemediation:\n  {sanitize_terminal_text(f.remediation_summary, max_len=400)}")
    snippets = rem.get("snippets") or {}
    if isinstance(snippets, dict) and snippets:
        click.echo("\nFix Snippets:")
        for lang, code in snippets.items():
            click.secho(f"  [{lang}]", fg="cyan")
            for line in str(code).splitlines():
                click.echo(f"    {line}")
    if evs:
        click.echo(f"\nEvidence ({len(evs)}):")
        for ev in evs:
            click.echo(f"  Type: {ev.evidence_type} (redacted={ev.redacted})")
            if ev.request_data:
                click.echo(f"  Req : {sanitize_terminal_text(ev.request_data, max_len=300)}")
            if ev.response_excerpt:
                click.echo(f"  Resp: {sanitize_terminal_text(ev.response_excerpt, max_len=300)}")


@findings_grp.command("status")
@click.argument("finding_id")
@click.argument("new_status", type=click.Choice(["open", "acknowledged", "accepted", "fixed", "false_positive"]))
@click.option("--reason", default=None, help="Optional reason/note.")
def findings_status(finding_id: str, new_status: str, reason: Optional[str]) -> None:
    """Update a finding status (e.g. false_positive) and record status_history & audit log."""
    clean_reason: Optional[str] = None
    if reason is not None:
        try:
            clean_reason = validate_non_empty(reason, "--reason", max_len=500, reject_null_words=True)
        except ValidationError as exc:
            raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            f = await _resolve_by_prefix(db, Finding, finding_id, "Finding")
            prev = f.status
            f.status = new_status
            f.false_positive_reason = clean_reason if clean_reason is not None else (None if new_status != "false_positive" else f.false_positive_reason)
            history = list(f.status_history or [])
            history.append({
                "from": prev,
                "to": new_status,
                "actor": _actor_name(),
                "reason": clean_reason,
                "changed_at": datetime.now(timezone.utc).isoformat(),
            })
            f.status_history = history
            db.add(AuditLog(
                scan_id=f.scan_id,
                target_id=f.target_id,
                action="finding.status_changed",
                actor=_actor_name(),
                details={"finding_id": str(f.id), "previous_status": prev, "new_status": new_status, "reason": clean_reason},
            ))
            await db.commit()
            return f

    f = _run(_exec())
    click.secho(f"Finding {str(f.id)[:8]} status updated to {f.status}.", fg="green")


# ── 5. `code-scan` group ──────────────────────────────────────────────────────

@cli.group("code-scan")
def code_scan_grp() -> None:
    """Run SAST (Semgrep), secret detection (Gitleaks), and SCA (OSV-Scanner)."""


@code_scan_grp.command("dir")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--name", default=None)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def code_scan_dir(path: Path, name: Optional[str], fail_on: Optional[str], as_json: bool) -> None:
    """Scan a local source directory."""
    try:
        scan_name = validate_non_empty(name or path.name, "--name", max_len=120)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            return await _persist_code_scan(db, path.resolve(), scan_name)

    s, findings = _run(_exec())
    _emit_code_scan_result(s, findings, as_json, fail_on)


@code_scan_grp.command("zip")
@click.argument("archive", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--name", default=None)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def code_scan_zip(archive: Path, name: Optional[str], fail_on: Optional[str], as_json: bool) -> None:
    """Scan a .zip source archive (with zip-slip, ZIP bomb, symlink & size protection)."""
    try:
        scan_name = validate_non_empty(name or archive.name, "--name", max_len=120, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))
    size = archive.stat().st_size
    if size == 0:
        raise click.ClickException("Archive file is empty.")
    if size > settings.MAX_UPLOAD_BYTES:
        raise click.ClickException(f"Archive exceeds maximum limit ({settings.MAX_UPLOAD_BYTES} bytes).")

    async def _exec():
        await init_db()
        with tempfile.TemporaryDirectory(prefix="cybert_zip_") as tmpdir:
            tmp_path = Path(tmpdir)
            _safe_extract_zip_path(archive, tmp_path)
            async with AsyncSessionFactory() as db:
                return await _persist_code_scan(db, tmp_path, scan_name)

    s, findings = _run(_exec())
    _emit_code_scan_result(s, findings, as_json, fail_on)


@code_scan_grp.command("git")
@click.argument("git_url")
@click.option("--name", default="git-repo", show_default=True)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def code_scan_git(git_url: str, name: str, fail_on: Optional[str], as_json: bool) -> None:
    """Clone and scan a public http(s) git repository (with loopback egress proxy, SSRF & symlink guards)."""
    try:
        scan_name = validate_non_empty(name, "--name", max_len=120, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    scope = _validate_git_url(git_url)
    git_bin = shutil.which("git")
    if not git_bin:
        raise click.ClickException("git binary not available.")

    async def _exec():
        await init_db()
        base = git_url.strip().rstrip("/")
        try:
            async with ScopeEnforcingClient(scope, rate_limit_rps=2.0, timeout=10.0) as client:
                await client.get(f"{base}/info/refs?service=git-upload-pack")
        except (ScopeViolation, SSRFBlocked) as exc:
            raise click.ClickException(f"Git SSRF/scope policy blocked preflight: {exc}")
        except Exception:
            pass

        _validate_git_url(git_url)
        with tempfile.TemporaryDirectory(prefix="cybert_git_") as tmpdir:
            async with LoopbackEgressProxy(scope) as proxy_url:
                res = await run_isolated_subprocess(
                    [
                        git_bin,
                        "-c", f"http.proxy={proxy_url}",
                        "-c", f"https.proxy={proxy_url}",
                        "-c", "http.followRedirects=false",
                        "-c", "core.symlinks=false",
                        "-c", "protocol.allow=never",
                        "-c", "protocol.http.allow=always",
                        "-c", "protocol.https.allow=always",
                        "clone",
                        "--depth", "50",
                        "--",
                        git_url.strip(),
                        tmpdir,
                    ],
                    timeout=120.0,
                    cpu_secs=settings.SUBPROCESS_CPU_SECS,
                    memory_mb=settings.SUBPROCESS_MEMORY_MB,
                )
            if res.timed_out:
                raise click.ClickException("git clone timed out.")
            if res.returncode != 0:
                raise click.ClickException(
                    f"git clone failed: {sanitize_terminal_text(res.stderr, max_len=200)}"
                )
            async with AsyncSessionFactory() as db:
                return await _persist_code_scan(db, Path(tmpdir), scan_name)

    s, findings = _run(_exec())
    _emit_code_scan_result(s, findings, as_json, fail_on)


def _emit_code_scan_result(s: Scan, findings: List[Finding], as_json: bool, fail_on: Optional[str]) -> None:
    if as_json:
        click.echo(json.dumps({
            "scan_id": str(s.id),
            "finding_count": len(findings),
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "findings": [_finding_to_dict(f) for f in findings],
        }, indent=2))
    else:
        click.secho(f"Code scan {s.id} complete — {len(findings)} finding(s)", fg="green", bold=True)
        _render_severity_bars(findings)
        _print_findings_table(findings)
    if _threshold_breached(findings, fail_on):
        raise SystemExit(2)


# ── 6. `api-test` group ───────────────────────────────────────────────────────

@cli.group("api-test")
def api_test_grp() -> None:
    """Import API specs, replay requests within scope, and run M4 API checks."""


@api_test_grp.command("import")
@click.argument("spec_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--base-url", default="", help="Base URL override when spec omits servers.")
@click.option("--out", "out_file", type=click.Path(dir_okay=False, path_type=Path), default=None)
@click.option("--json", "as_json", is_flag=True)
def api_test_import(spec_file: Path, base_url: str, out_file: Optional[Path], as_json: bool) -> None:
    """Import an OpenAPI, Postman v2, or HAR JSON file into endpoint definitions."""
    if base_url:
        try:
            base_url = validate_url(base_url)
        except ValidationError as exc:
            raise click.ClickException(str(exc))
    raw_text = spec_file.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise click.ClickException("API spec file is empty.")
    try:
        specs = import_api_spec(raw_text, base_url=base_url)
    except Exception as exc:
        raise click.ClickException(f"Failed to parse API spec: {exc}")

    endpoints = [
        {
            "method": s.method, "url": s.url, "headers": s.headers,
            "query_params": s.query_params, "body": s.body, "source_format": s.source_format,
        }
        for s in specs
    ]
    if out_file:
        out_file.write_text(json.dumps(endpoints, indent=2), encoding="utf-8")
        click.echo(f"Wrote {len(endpoints)} endpoint(s) to {out_file}")
    elif as_json:
        click.echo(json.dumps(endpoints, indent=2))
    else:
        click.echo(f"Imported {len(endpoints)} endpoint(s):")
        for ep in endpoints:
            click.echo(f"  {ep['method']:<7} {sanitize_terminal_text(ep['url'], max_len=120)}")


@api_test_grp.command("repeat")
@click.argument("method", type=click.Choice(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], case_sensitive=False))
@click.argument("url")
@click.option("--target-id", default=None, help="Verified Target ID whose scope applies.")
@click.option("-H", "--header", "headers_raw", multiple=True, help="HTTP header as 'Key: Value'.")
@click.option("--body", default=None, help="Raw body or JSON payload.")
@click.option("--allow-internal", is_flag=True, help="Allow internal targets when bound to a verified internal target.")
@click.option("--json", "as_json", is_flag=True)
def api_test_repeat(
    method: str,
    url: str,
    target_id: Optional[str],
    headers_raw: tuple[str, ...],
    body: Optional[str],
    allow_internal: bool,
    as_json: bool,
) -> None:
    """Replay a single HTTP request through ScopeEnforcingClient (blocks SSRF/rebinding)."""
    try:
        clean_url = validate_url(url)
    except ValidationError as exc:
        raise click.ClickException(str(exc))
    parsed = urlparse(clean_url)

    req_headers: Dict[str, str] = {}
    for h in headers_raw:
        if ":" not in h:
            raise click.ClickException(f"Invalid header {h!r}; expected 'Key: Value'.")
        k, v = h.split(":", 1)
        try:
            k_clean = validate_non_empty(k, "Header name", max_len=120)
            v_clean = validate_non_empty(v, "Header value", max_len=2000)
        except ValidationError as exc:
            raise click.ClickException(str(exc))
        req_headers[k_clean] = v_clean

    async def _exec():
        await init_db()
        if target_id:
            async with AsyncSessionFactory() as db:
                t = await _resolve_by_prefix(db, Target, target_id, "Target")
                if t.status != TargetStatus.VERIFIED.value:
                    raise click.ClickException("Target ownership is not verified.")
                scope = ScopeAllowlist(
                    allowed_hosts=t.allowed_hosts or [t.domain],
                    allowed_ips=t.allowed_ips or [],
                    allowed_ports=set(t.allowed_ports or [80, 443]),
                    allow_internal=bool(t.allow_internal and (allow_internal or settings.ALLOW_INTERNAL_TARGETS)),
                )
        else:
            host = (parsed.hostname or "").lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            scope = ScopeAllowlist(
                allowed_hosts=[host],
                allowed_ips=[host] if _is_ip(host) else [],
                allowed_ports={80, 443, port},
                allow_internal=False,
            )

        async with ScopeEnforcingClient(scope, rate_limit_rps=5.0) as client:
            kwargs: Dict[str, Any] = {"headers": req_headers}
            if body is not None:
                kwargs["content"] = body
            return await client.request(method.upper(), clean_url, **kwargs)

    try:
        resp = _run(_exec())
    except (ScopeViolation, SSRFBlocked) as exc:
        raise click.ClickException(f"Blocked by scope/SSRF policy: {exc}")

    excerpt = redact_secrets((resp.text or "")[:2000])
    if as_json:
        click.echo(json.dumps({
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body_excerpt": excerpt,
        }, indent=2))
    else:
        click.secho(f"HTTP {resp.status_code}", fg="cyan", bold=True)
        click.echo(sanitize_terminal_text(excerpt, max_len=2000))


@api_test_grp.command("run")
@click.argument("target_id")
@click.argument("target_url")
@click.option("--spec", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None,
              help="OpenAPI/Postman/HAR spec file or endpoints JSON.")
@click.option("--rate-limit-url", default=None)
@click.option("--rate-limit-burst", type=click.IntRange(2, 200), default=8)
@click.option("--authorized", is_flag=True, help="Required confirmation for active API probing.")
@click.option("--allow-internal", is_flag=True)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default=None)
@click.option("--json", "as_json", is_flag=True)
def api_test_run(
    target_id: str,
    target_url: str,
    spec: Optional[Path],
    rate_limit_url: Optional[str],
    rate_limit_burst: int,
    authorized: bool,
    allow_internal: bool,
    fail_on: Optional[str],
    as_json: bool,
) -> None:
    """Run active M4 API security suite against a verified Target."""
    if not authorized:
        raise click.ClickException("Active API testing requires --authorized.")
    if (
        rate_limit_burst > 15
        and settings.RATE_LIMIT_STRESS_DOCKER_ONLY
        and not settings.in_docker
    ):
        raise click.ClickException(
            "High-volume rate-limit hammering (burst > 15) is restricted to CyberT Docker containers. "
            "Run via `docker compose --profile loadtest run --rm loadtest`."
        )
    try:
        clean_target_url = validate_url(target_url)
        clean_rl_url = validate_url(rate_limit_url) if rate_limit_url else None
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    endpoints: List[Dict[str, Any]] = []
    if spec:
        raw_text = spec.read_text(encoding="utf-8")
        try:
            parsed_json = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise click.ClickException(f"Invalid JSON spec: {exc}")
        if isinstance(parsed_json, list):
            endpoints = parsed_json
        else:
            endpoints = [
                {
                    "method": s.method, "url": s.url, "headers": s.headers,
                    "query_params": s.query_params, "body": s.body,
                }
                for s in import_api_spec(raw_text, base_url=clean_target_url)
            ]

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            deny_reason = enforce_target_ready_for_scan(t)
            if deny_reason:
                await db.commit()
                raise click.ClickException(deny_reason)

            effective_internal = bool(t.allow_internal and (allow_internal or settings.ALLOW_INTERNAL_TARGETS))
            scope = ScopeAllowlist(
                allowed_hosts=t.allowed_hosts or [t.domain],
                allowed_ips=t.allowed_ips or [],
                allowed_ports=set(t.allowed_ports or [80, 443]),
                allow_internal=effective_internal,
            )
            try:
                enforce_scope(clean_target_url, scope)
                for ep in endpoints:
                    if ep.get("url"):
                        enforce_scope(ep["url"], scope)
                if clean_rl_url:
                    enforce_scope(clean_rl_url, scope)
            except (ScopeViolation, SSRFBlocked) as exc:
                raise click.ClickException(f"Scope/SSRF policy violation: {exc}")

            config = {
                "target_url": clean_target_url,
                "endpoints": endpoints,
                "rate_limit_url": clean_rl_url,
                "rate_limit_burst": rate_limit_burst,
            }
            scan = Scan(
                target_id=t.id,
                mode=ScanMode.ACTIVE.value,
                modules=["api_test"],
                config=config,
                active_confirmed=True,
                active_confirmed_at=datetime.now(timezone.utc),
                status=ScanStatus.RUNNING.value,
                started_at=datetime.now(timezone.utc),
            )
            db.add(scan)
            await db.flush()

            mod = ApiTestModule()
            raw_findings = [f async for f in mod.run_async(clean_target_url, scope, "active", config)]
            persisted: List[Finding] = []
            for raw in deduplicate_raw_findings(raw_findings):
                f = normalize_finding(raw, scan, t)
                db.add(f)
                await db.flush()
                ev = build_evidence(raw, f.id)
                if ev is not None:
                    db.add(ev)
                persisted.append(f)

            scan.status = ScanStatus.COMPLETED.value
            scan.completed_at = datetime.now(timezone.utc)
            scan.finding_count = len(persisted)
            scan.critical_count = sum(1 for f in persisted if f.severity_raw == Severity.CRITICAL.value)
            scan.high_count = sum(1 for f in persisted if f.severity_raw == Severity.HIGH.value)
            db.add(AuditLog(
                scan_id=scan.id,
                target_id=t.id,
                action="api_test.completed",
                actor=_actor_name(),
                details={"url": clean_target_url, "findings": len(persisted)},
            ))
            await db.commit()
            return scan, persisted

    s, findings = _run(_exec())
    if as_json:
        click.echo(json.dumps({
            "scan_id": str(s.id),
            "finding_count": len(findings),
            "findings": [_finding_to_dict(f) for f in findings],
        }, indent=2))
    else:
        click.secho(f"API test scan {s.id} complete — {len(findings)} finding(s)", fg="green", bold=True)
        _print_findings_table(findings)
    if _threshold_breached(findings, fail_on):
        raise SystemExit(2)


# ── 7. `schedules` group ──────────────────────────────────────────────────────

@cli.group("schedules")
def schedules_grp() -> None:
    """Create, manage, and execute recurring cron scan schedules."""


@schedules_grp.command("list")
@click.option("--json", "as_json", is_flag=True)
def schedules_list(as_json: bool) -> None:
    """List scan schedules."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            return (await db.execute(select(ScanSchedule).order_by(ScanSchedule.created_at.desc()))).scalars().all()

    items = _run(_exec())
    if as_json:
        click.echo(json.dumps([
            {
                "id": str(s.id), "name": s.name, "target_id": str(s.target_id),
                "cron": s.cron_expression, "mode": s.mode, "modules": s.modules, "enabled": s.enabled,
            }
            for s in items
        ], indent=2))
        return
    if not items:
        click.echo("No schedules configured.")
        return
    click.echo(f"{'ID':<10} {'ENABLED':<8} {'CRON':<16} {'MODE':<8} {'NAME'}")
    click.echo("-" * 70)
    for s in items:
        click.echo(f"{str(s.id)[:8]:<10} {str(s.enabled):<8} {s.cron_expression:<16} {s.mode:<8} {sanitize_terminal_text(s.name)}")


@schedules_grp.command("add")
@click.argument("name")
@click.argument("target_id")
@click.argument("cron_expression")
@click.option("--depth", type=click.Choice(["quick", "standard", "deep", "max"]), default="standard")
@click.option("--modules", default=None, help="Comma-separated modules override.")
@click.option("--authorized", is_flag=True, help="Required when scheduling active/deep/max scans.")
def schedules_add(
    name: str,
    target_id: str,
    cron_expression: str,
    depth: str,
    modules: Optional[str],
    authorized: bool,
) -> None:
    """Create a recurring 5-field cron scan schedule."""
    try:
        clean_name = validate_non_empty(name, "Schedule name", max_len=255)
        clean_cron = validate_cron(cron_expression)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    default_mods, mode = resolve_depth_plan(depth)
    if mode == ScanMode.ACTIVE.value and not authorized:
        raise click.ClickException("Scheduling deep/max active scans requires --authorized.")

    if modules is not None:
        valid_mods = set(registry.all_names())
        mod_list = [m.strip() for m in modules.split(",") if m.strip()]
        if not mod_list or any(m not in valid_mods for m in mod_list):
            raise click.ClickException(f"Invalid modules {modules!r}. Valid: {sorted(valid_mods)}")
    else:
        mod_list = default_mods

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            t = await _resolve_by_prefix(db, Target, target_id, "Target")
            if t.status != TargetStatus.VERIFIED.value:
                raise click.ClickException("Target must be verified before creating a schedule.")
            sched = ScanSchedule(
                name=clean_name,
                target_id=t.id,
                cron_expression=clean_cron,
                mode=mode,
                modules=mod_list,
                config={"depth": depth, "target_url": f"https://{t.domain}"},
                active_confirmed=(mode == ScanMode.ACTIVE.value and authorized),
                enabled=True,
            )
            db.add(sched)
            await db.commit()
            await db.refresh(sched)
            return sched

    s = _run(_exec())
    click.secho(f"Schedule created: {s.id} ({s.cron_expression})", fg="green")


@schedules_grp.command("pause")
@click.argument("schedule_id")
def schedules_pause(schedule_id: str) -> None:
    """Pause a schedule."""
    _toggle_schedule(schedule_id, False)


@schedules_grp.command("resume")
@click.argument("schedule_id")
def schedules_resume(schedule_id: str) -> None:
    """Resume a paused schedule."""
    _toggle_schedule(schedule_id, True)


def _toggle_schedule(schedule_id: str, enabled: bool) -> None:
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            s = await _resolve_by_prefix(db, ScanSchedule, schedule_id, "Schedule")
            s.enabled = enabled
            await db.commit()
            return s

    s = _run(_exec())
    click.echo(f"Schedule {str(s.id)[:8]} {'enabled' if enabled else 'paused'}.")


@schedules_grp.command("delete")
@click.argument("schedule_id")
def schedules_delete(schedule_id: str) -> None:
    """Delete a schedule."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            s = await _resolve_by_prefix(db, ScanSchedule, schedule_id, "Schedule")
            await db.delete(s)
            await db.commit()

    _run(_exec())
    click.echo("Schedule deleted.")


@schedules_grp.command("run-due")
@click.option("--allow-internal", is_flag=True)
def schedules_run_due(allow_internal: bool) -> None:
    """Evaluate enabled schedules against current UTC time and run due scans."""
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    async def _exec():
        await init_db()
        ran = 0
        async with AsyncSessionFactory() as db:
            items = (await db.execute(select(ScanSchedule).where(ScanSchedule.enabled.is_(True)))).scalars().all()
            for sched in items:
                if sched.last_run_at and sched.last_run_at.replace(second=0, microsecond=0) >= now:
                    continue
                if not cron_matches(sched.cron_expression, now):
                    continue
                t = await db.get(Target, sched.target_id)
                if not t or enforce_target_ready_for_scan(t) is not None:
                    await db.commit()
                    continue
                if sched.mode == ScanMode.ACTIVE.value and not sched.active_confirmed:
                    continue
                url = (sched.config or {}).get("target_url") or f"https://{t.domain}"
                depth = (sched.config or {}).get("depth", "standard")
                folder = validate_report_name(f"sched-{sched.name}-{now.strftime('%Y%m%d%H%M')}")
                dest = Path(settings.REPORTS_DIR) / folder
                await _execute_scan_pipeline(
                    db,
                    target=t,
                    url=url,
                    depth=depth,
                    modules=list(sched.modules or ["recon"]),
                    mode=sched.mode,
                    output_dir=dest,
                    active_confirmed=sched.active_confirmed,
                    allow_internal=allow_internal,
                )
                sched.last_run_at = now
                await db.commit()
                ran += 1
        return ran

    count = _run(_exec())
    click.echo(f"Executed {count} due schedule(s).")


# ── 8. `signers` & `auth` groups ─────────────────────────────────────────────

@cli.group("signers")
def signers_grp() -> None:
    """Manage Ed25519 trusted signers and cryptographic authorization envelopes."""


@signers_grp.command("generate")
@click.argument("key_id")
@click.argument("name")
@click.option("--out-dir", type=click.Path(file_okay=False, path_type=Path), default=None)
def signers_generate(key_id: str, name: str, out_dir: Optional[Path]) -> None:
    """Generate a new Ed25519 signer keypair and register its public key in the local trust store."""
    try:
        clean_id = validate_non_empty(key_id, "key_id", max_len=64, reject_null_words=True)
        clean_name = validate_non_empty(name, "name", max_len=120, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    priv_pem, pub_pem = generate_ed25519_keypair()
    dest_dir = out_dir or Path(settings.CYBERT_HOME) / "signer-keys"
    dest_dir.mkdir(parents=True, exist_ok=True)
    priv_path = dest_dir / f"{clean_id}.key"
    pub_path = dest_dir / f"{clean_id}.pub"
    priv_path.write_text(priv_pem, encoding="utf-8")
    pub_path.write_text(pub_pem, encoding="utf-8")
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            existing = (await db.execute(select(TrustedSignerKey).where(TrustedSignerKey.key_id == clean_id))).scalar_one_or_none()
            if existing:
                raise click.ClickException(f"Signer key_id {clean_id!r} already exists.")
            rec = TrustedSignerKey(
                key_id=clean_id,
                name=clean_name,
                algorithm="ed25519",
                public_key_pem=pub_pem,
                is_active=True,
                created_by=_actor_name(),
            )
            db.add(rec)
            await db.commit()

    _run(_exec())
    click.secho(f"Signer keypair generated & registered: {clean_id}", fg="bright_green")
    click.echo(f"  Private key (keep safe): {priv_path}")
    click.echo(f"  Public key  (trusted)  : {pub_path}")


@signers_grp.command("sign-auth")
@click.argument("key_id")
@click.argument("private_key_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("domain")
@click.option("--target-id", default=None)
@click.option("--days", type=click.IntRange(1, 365), default=30)
@click.option("--out", "out_file", type=click.Path(dir_okay=False, path_type=Path), required=True)
def signers_sign_auth(
    key_id: str,
    private_key_file: Path,
    domain: str,
    target_id: Optional[str],
    days: int,
    out_file: Path,
) -> None:
    """Sign an authorization .cauth JSON envelope for a target domain."""
    try:
        clean_domain = validate_domain(domain, allow_wildcard=False)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    payload = sign_authorization_envelope(
        key_id=key_id,
        private_key_pem=private_key_file.read_text(encoding="utf-8"),
        target_domain=clean_domain,
        target_id=target_id,
        valid_days=days,
    )
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    click.secho(f"Signed authorization envelope written to {out_file}", fg="bright_green")


@signers_grp.command("list")
def signers_list() -> None:
    """List registered trusted Ed25519 signer keys."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            return (await db.execute(select(TrustedSignerKey).order_by(TrustedSignerKey.created_at.desc()))).scalars().all()

    items = _run(_exec())
    if not items:
        click.echo("No trusted signers registered.")
        return
    for s in items:
        st = click.style("ACTIVE", fg="bright_green") if s.is_active else click.style("REVOKED", fg="red")
        click.echo(f"  {s.key_id:<20} {st:<18} {sanitize_terminal_text(s.name)}")


@signers_grp.command("add")
@click.argument("key_id")
@click.argument("name")
@click.argument("public_key_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def signers_add(key_id: str, name: str, public_key_file: Path) -> None:
    """Register an existing Ed25519 PEM public key into the trusted signers store."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        clean_id = validate_non_empty(key_id, "key_id", max_len=64, reject_null_words=True)
        clean_name = validate_non_empty(name, "name", max_len=120, reject_null_words=True)
        pem = public_key_file.read_text(encoding="utf-8")
        pub = serialization.load_pem_public_key(pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            raise ValidationError("Public key must be an Ed25519 key.")
    except (ValidationError, Exception) as exc:
        raise click.ClickException(f"Invalid signer key: {exc}")

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            existing = (await db.execute(select(TrustedSignerKey).where(TrustedSignerKey.key_id == clean_id))).scalar_one_or_none()
            if existing:
                raise click.ClickException(f"Signer key_id {clean_id!r} already exists.")
            rec = TrustedSignerKey(
                key_id=clean_id,
                name=clean_name,
                algorithm="ed25519",
                public_key_pem=pem.strip(),
                is_active=True,
                created_by=_actor_name(),
            )
            db.add(rec)
            await db.commit()

    _run(_exec())
    click.secho(f"Trusted signer added: {clean_id}", fg="bright_green")


@signers_grp.command("revoke")
@click.argument("key_id")
def signers_revoke(key_id: str) -> None:
    """Revoke a trusted Ed25519 signer key."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            rec = (await db.execute(select(TrustedSignerKey).where(TrustedSignerKey.key_id == key_id))).scalar_one_or_none()
            if not rec:
                raise click.ClickException(f"Signer {key_id!r} not found.")
            rec.is_active = False
            rec.revoked_at = datetime.now(timezone.utc)
            await db.commit()

    _run(_exec())
    click.secho(f"Signer revoked: {key_id}", fg="yellow")


@cli.group("auth")
def auth_grp() -> None:
    """Manage CyberT operator accounts and hashed API keys."""


@auth_grp.command("create-user")
@click.argument("username")
@click.option("--role", type=click.Choice(["admin", "operator", "viewer"]), default="operator")
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
def auth_create_user(username: str, role: str, password: str) -> None:
    """Create a local operator/admin account with bcrypt-sha256 password hash."""
    try:
        clean_user = validate_non_empty(username, "username", max_len=64, reject_null_words=True)
        pw_hash = hash_password(password)
    except (ValidationError, ValueError) as exc:
        raise click.ClickException(str(exc))

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            existing = (await db.execute(select(OperatorUser).where(OperatorUser.username == clean_user))).scalar_one_or_none()
            if existing:
                raise click.ClickException(f"User {clean_user!r} already exists.")
            user = OperatorUser(username=clean_user, password_hash=pw_hash, role=role, is_active=True)
            db.add(user)
            await db.commit()
            return user

    u = _run(_exec())
    click.secho(f"Operator account created: {u.username} (role={u.role})", fg="bright_green")


@auth_grp.command("create-key")
@click.argument("name")
@click.option("--role", type=click.Choice(["admin", "operator", "viewer"]), default="operator")
@click.option("--days", type=click.IntRange(1, 3650), default=90)
def auth_create_key(name: str, role: str, days: int) -> None:
    """Mint a hashed API key (plaintext token displayed once)."""
    try:
        clean_name = validate_non_empty(name, "API key name", max_len=120, reject_null_words=True)
    except ValidationError as exc:
        raise click.ClickException(str(exc))

    raw_key, prefix, digest = generate_api_key()
    expires_at = datetime.now(timezone.utc) + timedelta(days=days)

    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            rec = ApiKeyRecord(
                name=clean_name,
                key_prefix=prefix,
                key_hash=digest,
                role=role,
                expires_at=expires_at,
            )
            db.add(rec)
            await db.commit()
            return rec

    rec = _run(_exec())
    click.secho(f"API Key created ({rec.key_prefix}..., role={rec.role}, expires={expires_at.date()})", fg="bright_green")
    click.echo(f"  Token (store securely, shown once): {raw_key}")


@auth_grp.command("list-keys")
def auth_list_keys() -> None:
    """List DB-backed API keys (never reveals secrets)."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            return (await db.execute(select(ApiKeyRecord).order_by(ApiKeyRecord.created_at.desc()))).scalars().all()

    items = _run(_exec())
    if not items:
        click.echo("No API keys registered.")
        return
    for k in items:
        st = click.style("REVOKED", fg="red") if k.revoked_at else click.style("ACTIVE", fg="bright_green")
        click.echo(f"  {str(k.id)[:8]}  {k.key_prefix:<16} {st:<18} role={k.role:<9} name={sanitize_terminal_text(k.name)}")


@auth_grp.command("revoke-key")
@click.argument("key_id")
def auth_revoke_key(key_id: str) -> None:
    """Revoke a DB-backed API key by UUID or 8-char prefix."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            rec = await _resolve_by_prefix(db, ApiKeyRecord, key_id, "API Key")
            rec.revoked_at = datetime.now(timezone.utc)
            await db.commit()
            return rec

    rec = _run(_exec())
    click.secho(f"API key revoked: {rec.key_prefix} ({rec.id})", fg="yellow")


# ── 9. `audit` & `doctor` ─────────────────────────────────────────────────────

@cli.command("audit")
@click.option("--target-id", default=None)
@click.option("--scan-id", default=None)
@click.option("--limit", type=click.IntRange(1, 500), default=50, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def audit_cmd(target_id: Optional[str], scan_id: Optional[str], limit: int, as_json: bool) -> None:
    """Show immutable audit log entries."""
    async def _exec():
        await init_db()
        async with AsyncSessionFactory() as db:
            stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
            if target_id:
                t = await _resolve_by_prefix(db, Target, target_id, "Target")
                stmt = stmt.where(AuditLog.target_id == t.id)
            if scan_id:
                s = await _resolve_by_prefix(db, Scan, scan_id, "Scan")
                stmt = stmt.where(AuditLog.scan_id == s.id)
            return (await db.execute(stmt)).scalars().all()

    logs = _run(_exec())
    if as_json:
        click.echo(json.dumps([
            {
                "id": str(l.id), "action": l.action, "actor": l.actor,
                "target_id": str(l.target_id) if l.target_id else None,
                "scan_id": str(l.scan_id) if l.scan_id else None,
                "details": l.details, "created_at": str(l.created_at),
            }
            for l in logs
        ], indent=2))
        return
    if not logs:
        click.echo("No audit events recorded.")
        return
    for l in logs:
        click.echo(
            f"{str(l.created_at)[:19]}  {sanitize_terminal_text(l.actor, max_len=20):<20}  "
            f"{l.action:<28}  {sanitize_terminal_text(json.dumps(l.details), max_len=160)}"
        )


@cli.command("doctor")
@click.option("--json", "as_json", is_flag=True)
def doctor_cmd(as_json: bool) -> None:
    """Verify local runtime configuration, database, secret hygiene, and scanner engines."""
    async def _check_db():
        await init_db()
        return True

    db_ok = _run(_check_db())
    engines = []
    tools_dict: Dict[str, Any] = {}
    for name, install_hint, builtin_desc in _NATIVE_TOOLS_INFO:
        found_path = _find_host_binary(name)
        engines.append((name, found_path, install_hint, builtin_desc))
        tools_dict[name] = {
            "native_installed": bool(found_path),
            "path": found_path,
            "builtin_engine": builtin_desc,
        }

    report = {
        "name": APP_NAME,
        "tagline": APP_TAGLINE,
        "cybert_home": settings.CYBERT_HOME,
        "database_url": settings.DATABASE_URL,
        "database_ready": db_ok,
        "secret_key_length": len(settings.SECRET_KEY or ""),
        "allow_internal_targets": settings.ALLOW_INTERNAL_TARGETS,
        "strict_verify": settings.STRICT_VERIFY,
        "engines": tools_dict,
    }
    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    _print_banner()
    click.secho("  Runtime & Security Hygiene", bold=True)
    click.echo(f"    Home / State  : {settings.CYBERT_HOME}")
    click.echo(f"    Database      : {'OK' if db_ok else 'ERROR'} ({settings.DATABASE_URL})")
    click.echo(f"    Secret Key    : {'OK' if len(settings.SECRET_KEY or '') >= 32 else 'WEAK'} ({len(settings.SECRET_KEY or '')} chars)")
    click.echo(f"    Internal Mode : {settings.ALLOW_INTERNAL_TARGETS}")
    click.echo(f"    Strict Verify : {settings.STRICT_VERIFY}")
    click.echo(f"    Docker Runtime: {settings.in_docker} (heavy rate-limit stress docker-only={settings.RATE_LIMIT_STRESS_DOCKER_ONLY})")

    click.secho("\n  Scanner Engines (Note: external OS/Go binaries are NOT in requirements.txt)", bold=True)
    click.echo(f"  {'ENGINE':<13} {'STATUS':<16} {'ACTIVE CAPABILITY'}")
    click.echo("  " + "-" * 86)
    for name, found_path, install_hint, builtin_desc in engines:
        if found_path:
            status = click.style(f"{'NATIVE READY':<16}", fg="bright_green", bold=True)
            desc = f"{found_path}"
        elif name == "git":
            status = click.style(f"{'NOT FOUND':<16}", fg="red")
            desc = f"Install with: {install_hint}"
        else:
            status = click.style(f"{'BUILTIN READY':<16}", fg="cyan")
            desc = f"{builtin_desc} (optional: {install_hint})"
        click.echo(f"  {name:<13} {status} {desc}")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
