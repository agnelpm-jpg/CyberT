"""
Scans endpoints (hardened ownership, expiry, cancellation, partial-failure reporting).

POST   /scans                  — queue a new scan
GET    /scans                  — list scans (filter by target)
GET    /scans/{id}             — scan detail
DELETE /scans/{id}             — cancel queued/running scan
GET    /scans/{id}/report      — HTML report
GET    /scans/{id}/report.pdf  — PDF report
GET    /scans/{id}/export/sarif
GET    /scans/{id}/export/json
GET    /scans/{id}/diff
POST   /scans/{id}/retest
"""
from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.core.config import settings
from app.db.session import get_db
from app.models.finding import AuditLog, Finding
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.target import Target
from app.schemas.schemas import ScanCreate, ScanRead
from app.services.reporter import render_html_report, render_pdf_report, render_sarif_report
from app.services.scan_runner import enforce_target_ready_for_scan

router = APIRouter()


@router.post("", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Queue a new scan after enforcing verified non-expired target & active confirmation."""
    ctx = get_auth_context(request)
    target = await db.get(Target, payload.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)

    deny_reason = enforce_target_ready_for_scan(target)
    if deny_reason:
        await db.commit()
        raise HTTPException(status_code=403, detail=deny_reason)

    mode_val = payload.mode.value
    modules_val = [m.value for m in payload.modules]
    if mode_val == ScanMode.ACTIVE.value and not payload.active_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Active scan requires explicit confirmation (active_confirmed=true).",
        )

    scan = Scan(
        target_id=payload.target_id,
        owner_id=target.owner_id or ctx.user_id,
        mode=mode_val,
        modules=modules_val,
        config=payload.config,
        active_confirmed=payload.active_confirmed,
        status=ScanStatus.QUEUED.value,
    )
    db.add(scan)
    await db.flush()

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="scan.queued",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={
            "mode": mode_val,
            "modules": modules_val,
            "active_confirmed": payload.active_confirmed,
        },
    ))
    await db.commit()
    await db.refresh(scan)

    if settings.CELERY_ENABLED:
        try:
            from app.workers.scan_tasks import run_scan
            task = run_scan.apply_async(kwargs={"scan_id": str(scan.id)}, queue="scan")
            scan.celery_task_id = task.id
            await db.commit()
        except Exception as exc:
            import structlog
            structlog.get_logger().warning("celery_dispatch_failed", error=str(exc))

    return scan


@router.get("", response_model=List[ScanRead])
async def list_scans(
    request: Request,
    target_id: Optional[uuid.UUID] = Query(None),
    status_filter: Optional[ScanStatus] = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    stmt = select(Scan).order_by(Scan.queued_at.desc()).limit(limit).offset(offset)
    if not ctx.is_global_admin and ctx.user_id is not None:
        stmt = stmt.where(Scan.owner_id == ctx.user_id)
    if target_id:
        stmt = stmt.where(Scan.target_id == target_id)
    if status_filter is not None:
        stmt = stmt.where(Scan.status == status_filter.value)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/{scan_id}", response_model=ScanRead)
async def get_scan(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)
    return scan


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def cancel_scan(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    ctx = get_auth_context(request)
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=True)

    if scan.status not in (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value):
        raise HTTPException(status_code=400, detail="Scan cannot be cancelled in its current state")

    scan.cancel_requested = True
    if scan.celery_task_id:
        try:
            from app.workers.celery_app import celery_app
            celery_app.control.revoke(scan.celery_task_id, terminate=True)
        except Exception:
            pass

    if scan.status == ScanStatus.QUEUED.value:
        scan.status = ScanStatus.CANCELLED.value
    else:
        scan.status = ScanStatus.CANCELLED.value
    db.add(AuditLog(
        scan_id=scan.id,
        target_id=scan.target_id,
        action="scan.cancelled",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={},
    ))
    await db.commit()


@router.get("/{scan_id}/report", response_class=HTMLResponse)
async def get_scan_report(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)
    target = await db.get(Target, scan.target_id)
    findings = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    target_url = (scan.config or {}).get("target_url") or (f"https://{target.domain}" if target else "")
    html_doc = render_html_report(
        target_name=target.name if target else str(scan.target_id),
        target_url=target_url,
        scan_id=str(scan.id),
        mode=scan.mode,
        depth=(scan.config or {}).get("depth", "standard"),
        findings=findings,
        scan_status=scan.status,
        module_results=scan.module_results,
        error_message=scan.error_message,
        verification_method=target.verification_method if target else None,
    )
    return HTMLResponse(content=html_doc)


@router.get("/{scan_id}/report.pdf")
async def get_scan_report_pdf(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)
    target = await db.get(Target, scan.target_id)
    findings = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    target_url = (scan.config or {}).get("target_url") or (f"https://{target.domain}" if target else "")
    pdf_bytes = render_pdf_report(
        target_name=target.name if target else str(scan.target_id),
        target_url=target_url,
        scan_id=str(scan.id),
        mode=scan.mode,
        depth=(scan.config or {}).get("depth", "standard"),
        findings=findings,
        scan_status=scan.status,
        module_results=scan.module_results,
        error_message=scan.error_message,
        verification_method=target.verification_method if target else None,
    )
    return Response(content=pdf_bytes, media_type="application/pdf")


@router.get("/{scan_id}/export/sarif")
async def export_scan_sarif(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)
    target = await db.get(Target, scan.target_id)
    findings = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    target_url = (scan.config or {}).get("target_url") or (f"https://{target.domain}" if target else "")
    return JSONResponse(content=render_sarif_report(target_url=target_url, findings=findings, scan_status=scan.status))


@router.get("/{scan_id}/export/json")
async def export_scan_json(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)
    findings = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    return [
        {
            "id": str(f.id),
            "title": f.title,
            "category": f.category,
            "severity": f.severity_raw,
            "risk_score": f.risk_score,
            "cwe_ids": f.cwe_ids,
            "cve_ids": f.cve_ids,
            "owasp_top10": f.owasp_top10,
            "asvs_refs": f.asvs_refs,
            "nist_controls": f.nist_controls,
            "url": f.url,
            "param": f.param,
            "remediation": f.remediation_summary,
        }
        for f in findings
    ]


@router.get("/{scan_id}/diff")
async def diff_scan(
    scan_id: uuid.UUID,
    request: Request,
    previous_scan_id: Optional[uuid.UUID] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    from app.services.diff import diff_findings

    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, scan.owner_id, write=False)

    if previous_scan_id is None:
        previous_scan_id = scan.previous_scan_id

    if previous_scan_id is None:
        stmt = (
            select(Scan)
            .where(
                Scan.target_id == scan.target_id,
                Scan.id != scan.id,
                Scan.status.in_([ScanStatus.COMPLETED.value, ScanStatus.PARTIALLY_COMPLETED.value]),
                Scan.queued_at <= scan.queued_at,
            )
            .order_by(Scan.queued_at.desc())
            .limit(1)
        )
        prev_scan = (await db.execute(stmt)).scalar_one_or_none()
    else:
        prev_scan = await db.get(Scan, previous_scan_id)
        if prev_scan:
            ensure_resource_access(request, prev_scan.owner_id, write=False)

    if not prev_scan:
        raise HTTPException(status_code=404, detail="No previous scan found to diff against")

    curr_findings = (await db.execute(select(Finding).where(Finding.scan_id == scan.id))).scalars().all()
    prev_findings = (await db.execute(select(Finding).where(Finding.scan_id == prev_scan.id))).scalars().all()

    diff = diff_findings(list(prev_findings), list(curr_findings))
    return {"scan_id": str(scan.id), "previous_scan_id": str(prev_scan.id), **diff}


@router.post("/{scan_id}/retest", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
async def retest_scan(scan_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    ctx = get_auth_context(request)
    original = await db.get(Scan, scan_id)
    if not original:
        raise HTTPException(status_code=404, detail="Scan not found")
    ensure_resource_access(request, original.owner_id, write=True)

    target = await db.get(Target, original.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    deny_reason = enforce_target_ready_for_scan(target)
    if deny_reason:
        await db.commit()
        raise HTTPException(status_code=403, detail=deny_reason)

    if original.status not in (
        ScanStatus.COMPLETED.value,
        ScanStatus.PARTIALLY_COMPLETED.value,
        ScanStatus.FAILED.value,
        ScanStatus.CANCELLED.value,
    ):
        raise HTTPException(
            status_code=400,
            detail=f"Can only retest a finished/cancelled scan; current status: {original.status}",
        )

    new_scan = Scan(
        target_id=original.target_id,
        owner_id=original.owner_id or ctx.user_id,
        mode=original.mode,
        modules=original.modules,
        config=original.config,
        active_confirmed=original.active_confirmed,
        previous_scan_id=original.id,
        status=ScanStatus.QUEUED.value,
    )
    db.add(new_scan)
    await db.flush()

    db.add(AuditLog(
        scan_id=new_scan.id,
        target_id=original.target_id,
        action="scan.retest_queued",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"original_scan_id": str(original.id), "mode": original.mode},
    ))
    await db.commit()
    await db.refresh(new_scan)

    if settings.CELERY_ENABLED:
        try:
            from app.workers.scan_tasks import run_scan
            task = run_scan.apply_async(kwargs={"scan_id": str(new_scan.id)}, queue="scan")
            new_scan.celery_task_id = task.id
            await db.commit()
        except Exception:
            pass

    return new_scan
