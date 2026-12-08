"""SQLAlchemy async session factory."""
import os
from pathlib import Path

from sqlalchemy import event, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import NullPool

from app.core.config import settings

# Additive columns introduced after the initial pre-Alembic SQLite schema so
# existing ~/.cybert/cybert.db files upgrade cleanly on startup without data loss.
_SQLITE_ADDITIVE_COLUMNS = {
    "targets": (
        ("owner_id", "CHAR(32) REFERENCES operator_users(id) ON DELETE SET NULL"),
        ("verification_expires_at", "DATETIME"),
        ("verification_evidence", "JSON NOT NULL DEFAULT '{}'"),
        ("crypto_verified", "BOOLEAN NOT NULL DEFAULT 0"),
    ),
    "scans": (
        ("owner_id", "CHAR(32) REFERENCES operator_users(id) ON DELETE SET NULL"),
        ("module_results", "JSON NOT NULL DEFAULT '{}'"),
        ("cancel_requested", "BOOLEAN NOT NULL DEFAULT 0"),
    ),
    "findings": (
        ("operator_notes", "TEXT"),
        ("status_history", "JSON NOT NULL DEFAULT '[]'"),
    ),
    "audit_logs": (
        ("ip_address", "VARCHAR(64)"),
        ("status", "VARCHAR(20) NOT NULL DEFAULT 'success'"),
    ),
    "scan_schedules": (
        ("owner_id", "CHAR(32) REFERENCES operator_users(id) ON DELETE SET NULL"),
    ),
}

_SQLITE_ADDITIVE_INDEXES = (
    ("ix_targets_owner_id", "targets", "owner_id"),
    ("ix_scans_owner_id", "scans", "owner_id"),
    ("ix_scan_schedules_owner_id", "scan_schedules", "owner_id"),
)


def _reconcile_legacy_sqlite_schema(sync_conn) -> None:
    """Idempotently add missing columns/indexes on pre-hardening SQLite DBs."""
    inspector = inspect(sync_conn)
    existing_tables = set(inspector.get_table_names())
    migrated_targets = False

    for table_name, columns in _SQLITE_ADDITIVE_COLUMNS.items():
        if table_name not in existing_tables:
            continue
        existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
        for col_name, col_ddl in columns:
            if col_name not in existing_cols:
                sync_conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
                if table_name == "targets":
                    migrated_targets = True

    for idx_name, table_name, col_name in _SQLITE_ADDITIVE_INDEXES:
        if table_name in existing_tables:
            sync_conn.execute(
                text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table_name} ({col_name})")
            )

    if "targets" in existing_tables:
        if migrated_targets:
            sync_conn.execute(
                text("UPDATE targets SET status = 'pending' WHERE status = 'pending_verification'")
            )
            sync_conn.execute(
                text("UPDATE targets SET status = 'revoked' WHERE status = 'suspended'")
            )
        else:
            # Normalize any remaining pre-hardening target status values safely
            sync_conn.execute(
                text("UPDATE targets SET status = 'pending' WHERE status = 'pending_verification'")
            )
            sync_conn.execute(
                text("UPDATE targets SET status = 'revoked' WHERE status = 'suspended'")
            )


def _make_engine(url: str):
    is_sqlite = url.startswith("sqlite")
    kwargs = {"echo": settings.API_DEBUG}
    if is_sqlite:
        kwargs["poolclass"] = NullPool
    else:
        kwargs.update({
            "pool_pre_ping": True,
            "pool_size": 10,
            "max_overflow": 20,
        })
    eng = create_async_engine(url, **kwargs)
    if is_sqlite:
        @event.listens_for(eng.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _conn_record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            if ":memory:" not in url:
                cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()
    return eng


engine = _make_engine(settings.DATABASE_URL)

AsyncSessionFactory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


async def init_db() -> None:
    """Create local database tables and harden SQLite file permissions."""
    from app.models import auth, target, scan, finding, schedule  # noqa: F401 — registers models

    if settings.DATABASE_URL.startswith("sqlite") and ":///" in settings.DATABASE_URL and ":memory:" not in settings.DATABASE_URL:
        db_file = Path(settings.DATABASE_URL.split(":///", 1)[1])
        db_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(db_file.parent, 0o700)
        except OSError:
            pass

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if engine.dialect.name == "sqlite":
            await conn.run_sync(_reconcile_legacy_sqlite_schema)

    if settings.DATABASE_URL.startswith("sqlite") and ":///" in settings.DATABASE_URL and ":memory:" not in settings.DATABASE_URL:
        db_file = Path(settings.DATABASE_URL.split(":///", 1)[1])
        if db_file.exists():
            try:
                os.chmod(db_file, 0o600)
            except OSError:
                pass


async def get_db():
    """FastAPI dependency — yields an async session."""
    async with AsyncSessionFactory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
