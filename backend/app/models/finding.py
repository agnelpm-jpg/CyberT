"""
ORM models — Finding, Evidence, AuditLog.

Finding: normalized security finding from any module.
Evidence: attached proof (request/response/screenshot/HAR ref).
AuditLog: immutable record of who did what, when.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum as PyEnum
from typing import List, Optional

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text, Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.db.session import Base

JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


class Severity(str, PyEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(str, PyEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    FALSE_POSITIVE = "false_positive"


class Finding(Base):
    """
    Normalized finding schema (matches architecture doc).
    Every scanner module produces RawFinding objects; the normalizer
    maps them to this model.
    """
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )

    # Source
    module: Mapped[str] = mapped_column(String(50), nullable=False)   # e.g. "recon", "dast"
    source_tool: Mapped[Optional[str]] = mapped_column(String(100))   # e.g. "zap", "nuclei"

    # Classification
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    # e.g. "xss", "sqli", "missing-header", "cve", "secret", "open-port"

    severity_raw: Mapped[str] = mapped_column(String(20), nullable=False)
    # CWE IDs, CVE IDs, OWASP etc stored as JSON arrays
    cwe_ids: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    cve_ids: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    owasp_top10: Mapped[Optional[str]] = mapped_column(String(10))   # e.g. "A03:2021"
    nist_controls: Mapped[list] = mapped_column(JSON_TYPE, default=list)
    asvs_refs: Mapped[list] = mapped_column(JSON_TYPE, default=list)

    # Location
    url: Mapped[Optional[str]] = mapped_column(Text)
    param: Mapped[Optional[str]] = mapped_column(String(255))
    file_path: Mapped[Optional[str]] = mapped_column(Text)
    line_number: Mapped[Optional[int]] = mapped_column(Integer)
    port: Mapped[Optional[int]] = mapped_column(Integer)

    # Risk scoring (M7)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    exploitability_score: Mapped[Optional[float]] = mapped_column(Float)
    exposure_score: Mapped[Optional[float]] = mapped_column(Float)
    asset_criticality: Mapped[Optional[int]] = mapped_column(Integer)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    epss_score: Mapped[Optional[float]] = mapped_column(Float)
    kev_listed: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, index=True)

    # Status management
    status: Mapped[str] = mapped_column(
        String(30), default=FindingStatus.OPEN.value, index=True
    )
    false_positive_reason: Mapped[Optional[str]] = mapped_column(Text)
    operator_notes: Mapped[Optional[str]] = mapped_column(Text)
    status_history: Mapped[list] = mapped_column(JSON_TYPE, default=list)

    # Remediation
    remediation_summary: Mapped[Optional[str]] = mapped_column(Text)
    remediation_references: Mapped[list] = mapped_column(JSON_TYPE, default=list)

    # Raw tool output (truncated if huge; full ref in Evidence)
    raw_output: Mapped[Optional[str]] = mapped_column(Text)

    # Dedup key (category + location fingerprint)
    dedup_key: Mapped[Optional[str]] = mapped_column(String(512), index=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    # Relationships
    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings")  # noqa: F821
    evidence: Mapped[List["Evidence"]] = relationship("Evidence", back_populates="finding")


class Evidence(Base):
    """Attached proof for a finding — request/response, screenshot, HAR, PCAP."""
    __tablename__ = "evidence"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), index=True
    )

    evidence_type: Mapped[str] = mapped_column(String(50))
    # Types: "request_response", "screenshot", "har_ref", "pcap_ref", "tool_output_ref"

    # For request/response evidence (redacted before storage)
    request_data: Mapped[Optional[str]] = mapped_column(Text)
    response_excerpt: Mapped[Optional[str]] = mapped_column(Text)

    # For file-based evidence (stored in MinIO)
    storage_ref: Mapped[Optional[str]] = mapped_column(String(512))

    # Secrets redaction flag
    redacted: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    finding: Mapped["Finding"] = relationship("Finding", back_populates="evidence")


class AuditLog(Base):
    """
    Immutable audit trail: who scanned what, when, with which mode.
    Never updated — only inserted.
    """
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    target_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True
    )

    action: Mapped[str] = mapped_column(String(100), nullable=False)
    # e.g. "scan.started", "target.verified", "finding.status_changed"

    actor: Mapped[str] = mapped_column(String(255), default="system")
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="success")
    details: Mapped[dict] = mapped_column(JSON_TYPE, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    scan: Mapped[Optional["Scan"]] = relationship("Scan", back_populates="audit_logs")  # noqa: F821
