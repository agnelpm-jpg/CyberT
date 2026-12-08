"""
ORM models — Target and TargetOwnership.

Target: a client asset registered for scanning.
TargetOwnership: verification record proving the operator is authorized.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum as PyEnum
from typing import List, Optional

from sqlalchemy import (
    Boolean, DateTime, Enum, ForeignKey, Integer, JSON, String, Text,
    UniqueConstraint, Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.session import Base

JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class TargetStatus(str, PyEnum):
    UNVERIFIED = "unverified"
    PENDING = "pending"
    VERIFIED = "verified"
    EXPIRED = "expired"
    REVOKED = "revoked"


class VerificationMethod(str, PyEnum):
    DNS_TXT = "dns_txt"
    FILE_TOKEN = "file_token"
    SIGNED_AUTH = "signed_auth"
    OPERATOR_ATTESTATION = "operator_attestation"


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("operator_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text)

    # Scope definition (stored as JSON)
    allowed_hosts: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    allowed_ips: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    allowed_ports: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    allow_internal: Mapped[bool] = mapped_column(Boolean, default=False)

    # Verification
    status: Mapped[str] = mapped_column(
        String(50), default=TargetStatus.UNVERIFIED.value, index=True
    )
    verification_method: Mapped[Optional[str]] = mapped_column(String(50))
    verification_token: Mapped[Optional[str]] = mapped_column(String(255))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verification_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verification_evidence: Mapped[dict] = mapped_column(JSON_TYPE, default=dict)
    crypto_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_document_ref: Mapped[Optional[str]] = mapped_column(String(512))

    # Rate limit override (rps); None = use system default
    rate_limit_rps: Mapped[Optional[float]] = mapped_column()

    # Asset criticality (1-5, operator-set)
    asset_criticality: Mapped[int] = mapped_column(Integer, default=3)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    # Relationships
    scans: Mapped[List["Scan"]] = relationship("Scan", back_populates="target", cascade="all, delete-orphan")  # noqa: F821

    @property
    def is_expired(self) -> bool:
        exp = _ensure_utc(self.verification_expires_at)
        return exp is not None and exp <= _now()

    @property
    def is_verified(self) -> bool:
        return self.status == TargetStatus.VERIFIED.value and not self.is_expired
