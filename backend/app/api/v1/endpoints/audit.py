"""Audit log endpoints (RBAC-filtered & paginated)."""
from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_auth_context
from app.db.session import get_db
from app.models.finding import AuditLog
from app.schemas.schemas import AuditLogRead

router = APIRouter()


@router.get("", response_model=List[AuditLogRead])
async def list_audit_logs(
    request: Request,
    target_id: Optional[uuid.UUID] = Query(None),
    scan_id: Optional[uuid.UUID] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    if not ctx.is_global_admin:
        stmt = stmt.where(AuditLog.actor == ctx.actor)
    if target_id:
        stmt = stmt.where(AuditLog.target_id == target_id)
    if scan_id:
        stmt = stmt.where(AuditLog.scan_id == scan_id)
    result = await db.execute(stmt)
    return result.scalars().all()
