"""
ORM model — ScanSchedule.

A ScanSchedule defines a recurring scan via a cron expression,
using Celery Beat for execution.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, JSON, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.session import Base

JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


class ScanSchedule(Base):
    """Persistent definition of a periodic scan schedule."""

    __tablename__ = "scan_schedules"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("operator_users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Human-readable label
    name: Mapped[str] = mapped_column(String(255), nullable=False)

    # Cron expression (5-field standard, e.g. "0 2 * * 1")
    cron_expression: Mapped[str] = mapped_column(String(100), nullable=False)

    # Scan configuration mirrored from ScanCreate
    mode: Mapped[str] = mapped_column(String(20), default="passive")
    modules: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    config: Mapped[dict] = mapped_column(JSON_TYPE, default=dict)
    active_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)

    # State
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    # Relationships
    target: Mapped["Target"] = relationship("Target")  # noqa: F821
