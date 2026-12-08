"""Add auth/RBAC tables, signer trust store, target lifecycle expiry & scan partial-failure tracking.

Revision ID: 0002_hardening_auth_and_lifecycle
Revises: 0001_initial_schema
Create Date: 2026-12-02 02:56:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_hardening_auth_and_lifecycle"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "operator_users",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False, server_default="operator"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("username"),
        sa.UniqueConstraint("email"),
    )
    op.create_index("ix_operator_users_username", "operator_users", ["username"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("operator_users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("key_prefix", sa.String(length=20), nullable=False),
        sa.Column("key_hash", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False, server_default="operator"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("key_hash"),
    )
    op.create_index("ix_api_keys_user_id", "api_keys", ["user_id"])
    op.create_index("ix_api_keys_key_prefix", "api_keys", ["key_prefix"])
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    op.create_table(
        "auth_sessions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("operator_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("csrf_token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_auth_sessions_user_id", "auth_sessions", ["user_id"])
    op.create_index("ix_auth_sessions_token_hash", "auth_sessions", ["token_hash"], unique=True)

    op.create_table(
        "trusted_signer_keys",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False, server_default="ed25519"),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=100), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("key_id"),
    )
    op.create_index("ix_trusted_signer_keys_key_id", "trusted_signer_keys", ["key_id"], unique=True)

    with op.batch_alter_table("targets") as batch:
        batch.add_column(sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True))
        batch.add_column(sa.Column("verification_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("verification_evidence", JSON_TYPE, nullable=False, server_default="{}"))
        batch.add_column(sa.Column("crypto_verified", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.create_foreign_key(
            "fk_targets_owner_id",
            "operator_users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index("ix_targets_owner_id", ["owner_id"])

    op.execute("UPDATE targets SET status = 'pending' WHERE status = 'pending_verification'")
    op.execute("UPDATE targets SET status = 'revoked' WHERE status = 'suspended'")

    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True))
        batch.add_column(sa.Column("module_results", JSON_TYPE, nullable=False, server_default="{}"))
        batch.add_column(sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.create_foreign_key(
            "fk_scans_owner_id",
            "operator_users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index("ix_scans_owner_id", ["owner_id"])

    with op.batch_alter_table("findings") as batch:
        batch.add_column(sa.Column("operator_notes", sa.Text(), nullable=True))
        batch.add_column(sa.Column("status_history", JSON_TYPE, nullable=False, server_default="[]"))

    with op.batch_alter_table("audit_logs") as batch:
        batch.add_column(sa.Column("ip_address", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("status", sa.String(length=20), nullable=False, server_default="success"))

    with op.batch_alter_table("scan_schedules") as batch:
        batch.add_column(sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True))
        batch.create_foreign_key(
            "fk_scan_schedules_owner_id",
            "operator_users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index("ix_scan_schedules_owner_id", ["owner_id"])


def downgrade() -> None:
    with op.batch_alter_table("scan_schedules") as batch:
        batch.drop_index("ix_scan_schedules_owner_id")
        batch.drop_constraint("fk_scan_schedules_owner_id", type_="foreignkey")
        batch.drop_column("owner_id")

    with op.batch_alter_table("audit_logs") as batch:
        batch.drop_column("status")
        batch.drop_column("ip_address")

    with op.batch_alter_table("findings") as batch:
        batch.drop_column("status_history")
        batch.drop_column("operator_notes")

    with op.batch_alter_table("scans") as batch:
        batch.drop_index("ix_scans_owner_id")
        batch.drop_constraint("fk_scans_owner_id", type_="foreignkey")
        batch.drop_column("cancel_requested")
        batch.drop_column("module_results")
        batch.drop_column("owner_id")

    op.execute("UPDATE targets SET status = 'pending_verification' WHERE status IN ('unverified', 'pending')")
    op.execute("UPDATE targets SET status = 'suspended' WHERE status IN ('expired', 'revoked')")

    with op.batch_alter_table("targets") as batch:
        batch.drop_index("ix_targets_owner_id")
        batch.drop_constraint("fk_targets_owner_id", type_="foreignkey")
        batch.drop_column("crypto_verified")
        batch.drop_column("verification_evidence")
        batch.drop_column("verification_expires_at")
        batch.drop_column("owner_id")

    op.drop_table("trusted_signer_keys")
    op.drop_table("auth_sessions")
    op.drop_table("api_keys")
    op.drop_table("operator_users")
