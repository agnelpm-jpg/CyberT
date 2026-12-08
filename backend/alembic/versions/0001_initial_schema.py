"""Initial baseline schema migration for CyberT.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-02 02:55:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "targets",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("allowed_hosts", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("allowed_ips", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("allowed_ports", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("allow_internal", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(length=50), nullable=False, server_default="pending_verification"),
        sa.Column("verification_method", sa.String(length=50), nullable=True),
        sa.Column("verification_token", sa.String(length=255), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("auth_document_ref", sa.String(length=512), nullable=True),
        sa.Column("rate_limit_rps", sa.Float(), nullable=True),
        sa.Column("asset_criticality", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_targets_domain", "targets", ["domain"])
    op.create_index("ix_targets_status", "targets", ["status"])

    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("target_id", sa.Uuid(as_uuid=True), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mode", sa.String(length=20), nullable=False, server_default="passive"),
        sa.Column("modules", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("config", JSON_TYPE, nullable=False, server_default="{}"),
        sa.Column("active_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("active_confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="queued"),
        sa.Column("celery_task_id", sa.String(length=255), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("queued_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("critical_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("high_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("previous_scan_id", sa.Uuid(as_uuid=True), sa.ForeignKey("scans.id"), nullable=True),
    )
    op.create_index("ix_scans_target_id", "scans", ["target_id"])
    op.create_index("ix_scans_status", "scans", ["status"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_id", sa.Uuid(as_uuid=True), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("module", sa.String(length=50), nullable=False),
        sa.Column("source_tool", sa.String(length=100), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("severity_raw", sa.String(length=20), nullable=False),
        sa.Column("cwe_ids", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("cve_ids", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("owasp_top10", sa.String(length=10), nullable=True),
        sa.Column("nist_controls", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("asvs_refs", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("param", sa.String(length=255), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("line_number", sa.Integer(), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("exploitability_score", sa.Float(), nullable=True),
        sa.Column("exposure_score", sa.Float(), nullable=True),
        sa.Column("asset_criticality", sa.Integer(), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("epss_score", sa.Float(), nullable=True),
        sa.Column("kev_listed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("risk_score", sa.Float(), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="open"),
        sa.Column("false_positive_reason", sa.Text(), nullable=True),
        sa.Column("remediation_summary", sa.Text(), nullable=True),
        sa.Column("remediation_references", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("raw_output", sa.Text(), nullable=True),
        sa.Column("dedup_key", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])
    op.create_index("ix_findings_target_id", "findings", ["target_id"])
    op.create_index("ix_findings_category", "findings", ["category"])
    op.create_index("ix_findings_risk_score", "findings", ["risk_score"])
    op.create_index("ix_findings_status", "findings", ["status"])
    op.create_index("ix_findings_dedup_key", "findings", ["dedup_key"])

    op.create_table(
        "evidence",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("evidence_type", sa.String(length=50), nullable=False),
        sa.Column("request_data", sa.Text(), nullable=True),
        sa.Column("response_excerpt", sa.Text(), nullable=True),
        sa.Column("storage_ref", sa.String(length=512), nullable=True),
        sa.Column("redacted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_evidence_finding_id", "evidence", ["finding_id"])

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target_id", sa.Uuid(as_uuid=True), sa.ForeignKey("targets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False, server_default="system"),
        sa.Column("details", JSON_TYPE, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("target_id", sa.Uuid(as_uuid=True), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("cron_expression", sa.String(length=100), nullable=False),
        sa.Column("mode", sa.String(length=20), nullable=False, server_default="passive"),
        sa.Column("modules", JSON_TYPE, nullable=False, server_default="[]"),
        sa.Column("config", JSON_TYPE, nullable=False, server_default="{}"),
        sa.Column("active_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_scan_schedules_target_id", "scan_schedules", ["target_id"])


def downgrade() -> None:
    op.drop_table("scan_schedules")
    op.drop_table("audit_logs")
    op.drop_table("evidence")
    op.drop_table("findings")
    op.drop_table("scans")
    op.drop_table("targets")
