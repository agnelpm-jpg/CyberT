"""
Schedules endpoints — create, list, patch, delete periodic scan schedules (hardened validation & RBAC).
"""
from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.db.session import get_db
from app.models.finding import AuditLog
from app.models.scan import ScanMode
from app.models.schedule import ScanSchedule
from app.models.target import Target
from app.schemas.schemas import ScheduleCreate, SchedulePatch, ScheduleRead
from app.services.scan_runner import enforce_target_ready_for_scan

router = APIRouter()


@router.post("", response_model=ScheduleRead, status_code=status.HTTP_201_CREATED)
async def create_schedule(
    payload: ScheduleCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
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
    if mode_val == ScanMode.ACTIVE.value and not payload.active_confirmed:
        raise HTTPException(status_code=400, detail="active_confirmed must be True for active scan schedules")

    schedule = ScanSchedule(
        name=payload.name,
        target_id=payload.target_id,
        owner_id=target.owner_id or ctx.user_id,
        cron_expression=payload.cron_expression,
        mode=mode_val,
        modules=[m.value for m in payload.modules],
        config=payload.config,
        active_confirmed=payload.active_confirmed,
        enabled=True,
    )
    db.add(schedule)
    await db.flush()
    db.add(AuditLog(
        target_id=target.id,
        action="schedule.created",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"schedule_id": str(schedule.id), "cron": schedule.cron_expression},
    ))
    await db.commit()
    await db.refresh(schedule)
    return schedule


@router.get("", response_model=List[ScheduleRead])
async def list_schedules(
    request: Request,
    target_id: Optional[uuid.UUID] = Query(None),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    stmt = select(ScanSchedule).order_by(ScanSchedule.created_at.desc()).limit(limit).offset(offset)
    if not ctx.is_global_admin and ctx.user_id is not None:
        stmt = stmt.where(ScanSchedule.owner_id == ctx.user_id)
    if target_id:
        stmt = stmt.where(ScanSchedule.target_id == target_id)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/{schedule_id}", response_model=ScheduleRead)
async def get_schedule(schedule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    schedule = await db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    ensure_resource_access(request, schedule.owner_id, write=False)
    return schedule


@router.patch("/{schedule_id}", response_model=ScheduleRead)
async def update_schedule(
    schedule_id: uuid.UUID,
    payload: SchedulePatch,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    schedule = await db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    ensure_resource_access(request, schedule.owner_id, write=True)

    if payload.cron_expression is not None:
        schedule.cron_expression = payload.cron_expression
    if payload.enabled is not None:
        schedule.enabled = payload.enabled
    if payload.name is not None:
        schedule.name = payload.name

    await db.commit()
    await db.refresh(schedule)
    return schedule


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(schedule_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    schedule = await db.get(ScanSchedule, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    ensure_resource_access(request, schedule.owner_id, write=True)
    await db.delete(schedule)
    await db.commit()
