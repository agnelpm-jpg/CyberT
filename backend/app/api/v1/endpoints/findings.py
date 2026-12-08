"""Findings endpoints (hardened filtering, ownership scoping & status triage history)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.db.session import get_db
from app.models.finding import AuditLog, Evidence, Finding, FindingStatus, Severity
from app.models.scan import Scan
from app.schemas.schemas import FindingRead, FindingStatusUpdate
from app.services.remediation import get_remediation

router = APIRouter()


async def _get_authorized_finding(
    finding_id: uuid.UUID,
    request: Request,
    db: AsyncSession,
    *,
    write: bool = False,
) -> Finding:
    finding = await db.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    scan = await db.get(Scan, finding.scan_id)
    ensure_resource_access(request, scan.owner_id if scan else None, write=write)
    return finding


@router.get("", response_model=List[FindingRead])
async def list_findings(
    request: Request,
    scan_id: Optional[uuid.UUID] = Query(None),
    target_id: Optional[uuid.UUID] = Query(None),
    severity: Optional[Severity] = Query(None),
    status_filter: Optional[FindingStatus] = Query(None, alias="status"),
    module: Optional[str] = Query(None, max_length=50),
    search: Optional[str] = Query(None, max_length=200),
    sort_by: Literal["risk_score", "created_at", "severity"] = Query("risk_score"),
    sort_order: Literal["asc", "desc"] = Query("desc"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    sev_rank = case(
        (Finding.severity_raw == Severity.CRITICAL.value, 5),
        (Finding.severity_raw == Severity.HIGH.value, 4),
        (Finding.severity_raw == Severity.MEDIUM.value, 3),
        (Finding.severity_raw == Severity.LOW.value, 2),
        else_=1,
    )
    sort_col = {
        "risk_score": Finding.risk_score,
        "created_at": Finding.created_at,
        "severity": sev_rank,
    }[sort_by]
    order_expr = sort_col.asc() if sort_order == "asc" else sort_col.desc()
    if sort_by == "risk_score":
        order_expr = order_expr.nullslast()

    stmt = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .order_by(order_expr)
        .limit(limit)
        .offset(offset)
    )
    if not ctx.is_global_admin and ctx.user_id is not None:
        stmt = stmt.where(Scan.owner_id == ctx.user_id)
    if scan_id:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity_raw == severity.value)
    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter.value)
    if module:
        stmt = stmt.where(Finding.module == module.strip().lower())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Finding.title.ilike(pattern),
                Finding.category.ilike(pattern),
                Finding.url.ilike(pattern),
            )
        )
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/{finding_id}", response_model=FindingRead)
async def get_finding(
    finding_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    return await _get_authorized_finding(finding_id, request, db, write=False)


@router.get("/{finding_id}/evidence")
async def get_finding_evidence(
    finding_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Return redacted evidence records attached to a finding."""
    await _get_authorized_finding(finding_id, request, db, write=False)
    res = await db.execute(select(Evidence).where(Evidence.finding_id == finding_id))
    items = res.scalars().all()
    return [
        {
            "id": str(ev.id),
            "evidence_type": ev.evidence_type,
            "request_data": ev.request_data,
            "response_excerpt": ev.response_excerpt,
            "storage_ref": ev.storage_ref,
            "redacted": ev.redacted,
            "created_at": ev.created_at,
        }
        for ev in items
    ]


@router.get("/{finding_id}/remediation")
async def get_finding_remediation(
    finding_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Return multi-stack remediation guidance and code snippets for a finding."""
    finding = await _get_authorized_finding(finding_id, request, db, write=False)
    lib = get_remediation(finding.category)
    return {
        "finding_id": str(finding.id),
        "category": finding.category,
        "summary": lib.get("summary") or finding.remediation_summary or "",
        "snippets": lib.get("snippets") or {},
        "references": lib.get("references") or finding.remediation_references or [],
    }


@router.patch("/{finding_id}/status", response_model=FindingRead)
async def update_finding_status(
    finding_id: uuid.UUID,
    payload: FindingStatusUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    finding = await _get_authorized_finding(finding_id, request, db, write=True)

    previous_status = finding.status
    new_status = payload.status.value
    finding.status = new_status
    if payload.false_positive_reason is not None:
        finding.false_positive_reason = payload.false_positive_reason
    elif new_status != "false_positive":
        finding.false_positive_reason = None

    if payload.operator_notes is not None:
        finding.operator_notes = payload.operator_notes

    history = list(finding.status_history or [])
    history.append({
        "from": previous_status,
        "to": new_status,
        "actor": ctx.actor,
        "reason": payload.false_positive_reason,
        "notes": payload.operator_notes,
        "changed_at": datetime.now(timezone.utc).isoformat(),
    })
    finding.status_history = history

    db.add(AuditLog(
        scan_id=finding.scan_id,
        target_id=finding.target_id,
        action="finding.status_changed",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={
            "finding_id": str(finding.id),
            "previous_status": previous_status,
            "new_status": new_status,
            "reason": payload.false_positive_reason,
        },
    ))
    await db.commit()
    await db.refresh(finding)
    return finding
