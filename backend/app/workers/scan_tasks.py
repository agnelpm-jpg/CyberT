"""
Celery scan tasks — orchestrates module execution inside the worker.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict

import structlog

from app.workers.celery_app import celery_app

logger = structlog.get_logger(__name__)


def _run_async(coro):
    """Run an async coroutine cleanly under Python 3.13 without deprecated get_event_loop()."""
    return asyncio.run(coro)


@celery_app.task(bind=True, name="app.workers.scan_tasks.run_scan")
def run_scan(self, scan_id: str, **kwargs):
    """Main scan orchestration task inside the Celery worker."""
    return _run_async(_run_scan_async(self, scan_id))


async def _run_scan_async(task, scan_id: str):
    from app.db.session import AsyncSessionFactory
    from app.services.scan_runner import execute_scan_by_id

    return await execute_scan_by_id(
        AsyncSessionFactory,
        scan_id,
        task_id=getattr(getattr(task, "request", None), "id", None),
    )


def _cron_field_matches(field: str, value: int) -> bool:
    """Match a single 5-field cron token (*, */n, a, a-b, comma-separated)."""
    for part in field.split(","):
        part = part.strip()
        if part == "*":
            return True
        if part.startswith("*/"):
            try:
                step = int(part[2:])
                if step > 0 and value % step == 0:
                    return True
            except ValueError:
                continue
        elif "-" in part:
            try:
                lo_s, hi_s = part.split("-", 1)
                if int(lo_s) <= value <= int(hi_s):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(part) == value:
                    return True
            except ValueError:
                continue
    return False


def cron_matches(expr: str, dt: datetime) -> bool:
    """Return True if a 5-field cron expression (min hour day month weekday) matches dt."""
    parts = expr.strip().split()
    if len(parts) != 5:
        return False
    minute, hour, day, month, weekday = parts
    cron_dow = (dt.weekday() + 1) % 7
    return (
        _cron_field_matches(minute, dt.minute)
        and _cron_field_matches(hour, dt.hour)
        and _cron_field_matches(day, dt.day)
        and _cron_field_matches(month, dt.month)
        and (_cron_field_matches(weekday, cron_dow) or (cron_dow == 0 and _cron_field_matches(weekday, 7)))
    )


@celery_app.task(name="app.workers.scan_tasks.run_due_schedules")
def run_due_schedules():
    """Celery Beat tick: evaluate enabled ScanSchedules and queue due scans."""
    return _run_async(_run_due_schedules_async())


async def _run_due_schedules_async() -> Dict[str, Any]:
    from sqlalchemy import select
    from app.db.session import AsyncSessionFactory
    from app.models.finding import AuditLog
    from app.models.scan import Scan, ScanStatus
    from app.models.schedule import ScanSchedule
    from app.models.target import Target, TargetStatus
    from app.services.scan_runner import enforce_target_ready_for_scan

    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    queued = 0

    async with AsyncSessionFactory() as db:
        res = await db.execute(select(ScanSchedule).where(ScanSchedule.enabled.is_(True)))
        schedules = res.scalars().all()
        for sched in schedules:
            if sched.last_run_at and sched.last_run_at.replace(second=0, microsecond=0) >= now:
                continue
            if not cron_matches(sched.cron_expression, now):
                continue
            target = await db.get(Target, sched.target_id)
            if not target or enforce_target_ready_for_scan(target) is not None:
                await db.commit()
                continue
            if sched.mode == "active" and not sched.active_confirmed:
                continue

            scan = Scan(
                target_id=sched.target_id,
                owner_id=sched.owner_id,
                mode=sched.mode,
                modules=sched.modules,
                config=sched.config,
                active_confirmed=sched.active_confirmed,
                status=ScanStatus.QUEUED.value,
            )
            db.add(scan)
            await db.flush()
            sched.last_run_at = now
            db.add(AuditLog(
                scan_id=scan.id,
                target_id=sched.target_id,
                action="schedule.triggered",
                details={"schedule_id": str(sched.id)},
            ))
            await db.commit()

            try:
                task = run_scan.apply_async(kwargs={"scan_id": str(scan.id)}, queue="scan")
                scan.celery_task_id = task.id
                await db.commit()
            except Exception as exc:
                logger.warning("scheduled_dispatch_failed", schedule_id=str(sched.id), error=str(exc))
            queued += 1

    return {"checked": len(schedules), "queued": queued}
