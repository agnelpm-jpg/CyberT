"""
Unified async scan orchestration engine used by Celery workers, API endpoints,
quick-scan, and CLI execution.

Features:
  - Target lifecycle & verification expiry enforcement
  - Cooperative cancellation checks between modules
  - Concurrency semaphore bounded by `settings.MAX_CONCURRENT_SCANS`
  - Per-module timeout & exception isolation yielding `completed`,
    `partially_completed`, `failed`, or `cancelled` statuses cleanly
  - Deduplication, CVE enrichment, contextual risk scoring, evidence & audit logging
"""
from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.scope import ScopeAllowlist
from app.models.finding import AuditLog, Finding, Severity
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.target import Target, TargetStatus
from app.modules import registry
from app.modules.base import BaseModule, RawFinding
from app.services.docker_orchestrator import try_execute_max_docker_modules

logger = structlog.get_logger(__name__)

_SCAN_SEMAPHORE: Optional[asyncio.Semaphore] = None


def _get_scan_semaphore() -> asyncio.Semaphore:
    global _SCAN_SEMAPHORE
    if _SCAN_SEMAPHORE is None:
        _SCAN_SEMAPHORE = asyncio.Semaphore(max(1, int(settings.MAX_CONCURRENT_SCANS)))
    return _SCAN_SEMAPHORE


async def _collect_module(
    module_name: str,
    target: Target,
    scan: Scan,
    scope: ScopeAllowlist,
) -> List[RawFinding]:
    module_cls = registry.get(module_name)
    if not module_cls:
        raise ValueError(f"Unknown module: {module_name}")

    module = module_cls()
    if not module.can_run(scan.mode):
        return []

    target_url = (scan.config or {}).get("target_url") or f"https://{target.domain}"
    collected: List[RawFinding] = []

    if type(module).run_async is not BaseModule.run_async:
        async for raw in module.run_async(target_url, scope, scan.mode, scan.config):
            collected.append(raw)
    else:
        for raw in module.run(target_url, scope, scan.mode, scan.config):
            collected.append(raw)

    return collected


def build_scope_from_target(target: Target) -> ScopeAllowlist:
    return ScopeAllowlist(
        allowed_hosts=target.allowed_hosts or [target.domain],
        allowed_ips=target.allowed_ips or [],
        allowed_ports=set(target.allowed_ports) if target.allowed_ports else {80, 443},
        allow_internal=bool(target.allow_internal and settings.ALLOW_INTERNAL_TARGETS),
    )


def enforce_target_ready_for_scan(target: Target) -> Optional[str]:
    """
    Validate target verification status & expiration.
    If expired, mutates `target.status = TargetStatus.EXPIRED` and returns denial reason.
    Returns None when target is verified and valid.
    """
    if target.status == TargetStatus.VERIFIED.value and target.is_expired:
        target.status = TargetStatus.EXPIRED.value
        return "Target ownership verification has expired. Re-verify before scanning."
    if target.status != TargetStatus.VERIFIED.value:
        return (
            f"Target ownership not verified (status={target.status}). "
            "Complete verification before scanning."
        )
    return None


async def execute_scan_with_session(
    db: AsyncSession,
    scan: Scan,
    target: Target,
    *,
    actor: str = "system",
    task_id: Optional[str] = None,
) -> List[Finding]:
    """
    Execute a prepared `(scan, target)` pair inside the supplied AsyncSession.
    Does not commit if caller handles final bundling; commits state transitions at milestones.
    """
    deny_reason = enforce_target_ready_for_scan(target)
    if deny_reason:
        scan.status = ScanStatus.FAILED.value
        scan.error_message = deny_reason
        if target.status == TargetStatus.EXPIRED.value:
            db.add(AuditLog(
                target_id=target.id,
                scan_id=scan.id,
                action="target.expired",
                actor=actor,
                details={"domain": target.domain},
            ))
        db.add(AuditLog(
            scan_id=scan.id,
            target_id=target.id,
            action="scan.blocked_unverified",
            actor=actor,
            status="denied",
            details={"reason": deny_reason, "task_id": task_id},
        ))
        await db.commit()
        return []

    if scan.mode == ScanMode.ACTIVE.value and not scan.active_confirmed:
        scan.status = ScanStatus.FAILED.value
        scan.error_message = "Active scan requires explicit confirmation (active_confirmed=true)."
        db.add(AuditLog(
            scan_id=scan.id,
            target_id=target.id,
            action="scan.blocked_unconfirmed",
            actor=actor,
            status="denied",
            details={"mode": scan.mode},
        ))
        await db.commit()
        return []

    scope = build_scope_from_target(target)
    scan.status = ScanStatus.RUNNING.value
    scan.started_at = datetime.now(timezone.utc)
    if task_id:
        scan.celery_task_id = task_id
    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="scan.started",
        actor=actor,
        details={"mode": scan.mode, "modules": scan.modules},
    ))
    await db.commit()

    raw_findings: List[RawFinding] = []
    module_results: Dict[str, Any] = {}
    cancelled = False
    any_succeeded = False
    failed_modules: List[str] = []

    sem = _get_scan_semaphore()
    async with sem:
        planned = list(scan.modules or [])
        scan_depth = str((scan.config or {}).get("depth", "standard"))
        target_url = str((scan.config or {}).get("target_url") or f"https://{target.domain}")
        docker_handled: set[str] = set()

        # Docker activates automatically ONLY in `max` mode for sandbox + api_test burst
        if scan_depth == "max" and scan.mode == ScanMode.ACTIVE.value:
            docker_res = await try_execute_max_docker_modules(
                target_url=target_url,
                scope=scope,
                depth=scan_depth,
                planned_modules=planned,
                rate_limit_burst=(scan.config or {}).get("rate_limit_burst"),
            )
            if docker_res is not None:
                d_findings, d_meta, docker_handled = docker_res
                raw_findings.extend(d_findings)
                module_results.update(d_meta)
                for m_name, m_info in d_meta.items():
                    if m_info.get("status") == "completed":
                        any_succeeded = True
                    else:
                        failed_modules.append(m_name)

        for mod_name in planned:
            if mod_name in docker_handled:
                continue
            await db.refresh(scan)
            if scan.cancel_requested or scan.status == ScanStatus.CANCELLED.value:
                cancelled = True
                module_results[mod_name] = {"status": "cancelled", "findings": 0}
                continue

            mod_cls = registry.get(mod_name)
            if not mod_cls:
                module_results[mod_name] = {"status": "failed", "findings": 0, "error": "Unknown module"}
                failed_modules.append(mod_name)
                continue

            mod_instance = mod_cls()
            if not mod_instance.can_run(scan.mode):
                module_results[mod_name] = {
                    "status": "skipped",
                    "findings": 0,
                    "reason": f"Skipped in {scan.mode} mode",
                }
                any_succeeded = True
                continue

            t0 = time.monotonic()
            try:
                collected = await asyncio.wait_for(
                    _collect_module(mod_name, target, scan, scope),
                    timeout=float(settings.MODULE_TIMEOUT_SECS),
                )
                raw_findings.extend(collected)
                any_succeeded = True
                module_results[mod_name] = {
                    "status": "completed",
                    "findings": len(collected),
                    "duration_ms": round((time.monotonic() - t0) * 1000, 1),
                }
            except asyncio.TimeoutError:
                failed_modules.append(mod_name)
                module_results[mod_name] = {
                    "status": "timed_out",
                    "findings": 0,
                    "duration_ms": round((time.monotonic() - t0) * 1000, 1),
                    "error": f"Timed out after {settings.MODULE_TIMEOUT_SECS}s",
                }
                logger.warning("scan_module_timed_out", scan_id=str(scan.id), module=mod_name)
            except asyncio.CancelledError:
                cancelled = True
                module_results[mod_name] = {"status": "cancelled", "findings": 0}
                break
            except Exception as exc:
                failed_modules.append(mod_name)
                module_results[mod_name] = {
                    "status": "failed",
                    "findings": 0,
                    "duration_ms": round((time.monotonic() - t0) * 1000, 1),
                    "error": str(exc)[:300],
                }
                logger.exception("scan_module_error", scan_id=str(scan.id), module=mod_name, error=str(exc))

    from app.services.cve_enrichment import enrich_cves
    from app.services.dedup import deduplicate_raw_findings
    from app.services.normalizer import apply_cve_risk_rescore, build_evidence, normalize_finding

    findings: List[Finding] = []
    for raw in deduplicate_raw_findings(raw_findings):
        finding = normalize_finding(raw, scan, target)
        if finding.cve_ids:
            enr = await enrich_cves(finding.cve_ids, online=settings.CVE_ONLINE_ENRICHMENT)
            finding.cvss_score = enr.cvss_score
            finding.epss_score = enr.epss_score
            finding.kev_listed = enr.kev_listed
            apply_cve_risk_rescore(finding, target)
        db.add(finding)
        await db.flush()
        ev = build_evidence(raw, finding.id)
        if ev is not None:
            db.add(ev)
        findings.append(finding)

    scan.module_results = module_results
    scan.completed_at = datetime.now(timezone.utc)
    scan.finding_count = len(findings)
    scan.critical_count = sum(1 for f in findings if f.severity_raw == Severity.CRITICAL.value)
    scan.high_count = sum(1 for f in findings if f.severity_raw == Severity.HIGH.value)

    if cancelled:
        scan.status = ScanStatus.CANCELLED.value
        scan.error_message = "Scan cancelled by operator."
    elif failed_modules and any_succeeded:
        scan.status = ScanStatus.PARTIALLY_COMPLETED.value
        scan.error_message = (
            f"Partial failure in module(s): {', '.join(failed_modules)}. "
            "Available findings were preserved."
        )
    elif failed_modules and not any_succeeded:
        scan.status = ScanStatus.FAILED.value
        scan.error_message = f"All executed module(s) failed: {', '.join(failed_modules)}"
    else:
        scan.status = ScanStatus.COMPLETED.value

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action=f"scan.{scan.status}",
        actor=actor,
        status="warning" if scan.status == ScanStatus.PARTIALLY_COMPLETED.value else "success",
        details={
            "findings": len(findings),
            "status": scan.status,
            "failed_modules": failed_modules,
        },
    ))
    await db.commit()
    return findings


async def execute_scan_by_id(
    session_factory,
    scan_id: str,
    *,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Load scan + target from `session_factory` and run full orchestrated scan pipeline."""
    async with session_factory() as db:
        scan = await db.get(Scan, uuid.UUID(str(scan_id)))
        if not scan:
            logger.error("scan_not_found", scan_id=scan_id)
            return {"error": "scan not found"}

        target = await db.get(Target, scan.target_id)
        if not target:
            scan.status = ScanStatus.FAILED.value
            scan.error_message = "Target not found"
            await db.commit()
            return {"error": "target not found"}

        findings = await execute_scan_with_session(
            db,
            scan,
            target,
            actor="worker",
            task_id=task_id,
        )
        return {
            "scan_id": str(scan.id),
            "status": scan.status,
            "findings": len(findings),
            "module_results": scan.module_results,
        }
