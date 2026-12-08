"""
ORM models — Scan.

A Scan represents one execution of one or more modules against a Target.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum as PyEnum
from typing import List, Optional

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, JSON, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.session import Base

JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


class ScanMode(str, PyEnum):
    PASSIVE = "passive"
    ACTIVE = "active"


class ScanStatus(str, PyEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("operator_users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Scan configuration
    mode: Mapped[str] = mapped_column(
        String(20), default=ScanMode.PASSIVE.value, nullable=False
    )
    modules: Mapped[list] = mapped_column(JSON_TYPE, default=list)   # e.g. ["recon", "ports"]
    config: Mapped[dict] = mapped_column(JSON_TYPE, default=dict)    # module-specific config
    module_results: Mapped[dict] = mapped_column(JSON_TYPE, default=dict)

    # Active mode explicit confirmation
    active_confirmed: Mapped[bool] = mapped_column(default=False)
    active_confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    cancel_requested: Mapped[bool] = mapped_column(default=False)

    # State
    status: Mapped[str] = mapped_column(
        String(30), default=ScanStatus.QUEUED.value, index=True
    )
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(255))
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    # Timing
    queued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    # Summary (populated on completion)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)

    # Scan diff reference (previous scan for comparison)
    previous_scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scans.id"), nullable=True
    )

    # Relationships
    target: Mapped["Target"] = relationship("Target", back_populates="scans")  # noqa: F821
    findings: Mapped[List["Finding"]] = relationship("Finding", back_populates="scan")  # noqa: F821
    audit_logs: Mapped[List["AuditLog"]] = relationship("AuditLog", back_populates="scan")  # noqa: F821
