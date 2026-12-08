"""
Integration tests for the FastAPI endpoints (Phase 1).

Uses httpx AsyncClient against a test app with an in-memory SQLite DB.
No real network calls are made.
"""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.session import Base, get_db
from app.main import app
from tests.conftest import crypto_verify_target

# ── Test database (SQLite in-memory) ─────────────────────────────────────────

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSessionFactory = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)


async def override_get_db():
    async with TestSessionFactory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    """Create all tables before each test, drop after."""
    from app.core.config import settings
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.API_AUTH_ENABLED = True
    settings.API_KEYS = ["test-api-key"]
    settings.ALLOW_INTERNAL_TARGETS = True
    # Import all models so they register with Base
    from app.models import auth, target, scan, finding, schedule  # noqa: F401
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    app.dependency_overrides[get_db] = override_get_db
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await test_engine.dispose()
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": "test-api-key"},
    ) as ac:
        yield ac


# ── Target lifecycle ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_create_target(client):
    resp = await client.post("/api/v1/targets", json={
        "name": "Juice Shop",
        "domain": "localhost",
        "allowed_hosts": ["localhost"],
        "allowed_ports": [3000],
        "verification_method": "signed_auth",
    })
    assert resp.status_code == 201
    data = resp.json()
    assert data["domain"] == "localhost"
    assert data["status"] == "unverified"
    assert data["verification_token"] is not None


@pytest.mark.asyncio
async def test_list_targets_empty(client):
    resp = await client.get("/api/v1/targets")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_target_not_found(client):
    resp = await client.get(f"/api/v1/targets/{uuid.uuid4()}")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_scan_blocked_unverified_target(client):
    """Creating a scan on an unverified target must be rejected (403)."""
    # Create target (pending_verification)
    create_resp = await client.post("/api/v1/targets", json={
        "name": "Test Target",
        "domain": "example.com",
        "allowed_hosts": ["example.com"],
        "allowed_ports": [443],
        "verification_method": "dns_txt",
    })
    target_id = create_resp.json()["id"]

    # Attempt scan without verification
    scan_resp = await client.post("/api/v1/scans", json={
        "target_id": target_id,
        "mode": "passive",
        "modules": ["recon"],
    })
    assert scan_resp.status_code == 403
    assert "not verified" in scan_resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_active_scan_blocked_without_confirmation(client):
    """Active scan must be rejected if active_confirmed is false."""
    # This is validated at the Pydantic layer — returns 422
    resp = await client.post("/api/v1/scans", json={
        "target_id": str(uuid.uuid4()),
        "mode": "active",
        "modules": ["dast"],
        "active_confirmed": False,
    })
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_scan_allowed_on_verified_target(client):
    """A scan on a signed-auth verified target should be queued (201)."""
    # Create target
    create_resp = await client.post("/api/v1/targets", json={
        "name": "Authorized Target",
        "domain": "localhost",
        "allowed_hosts": ["localhost"],
        "allowed_ports": [3000],
        "verification_method": "signed_auth",
    })
    target_id = create_resp.json()["id"]

    # Verify via real Ed25519 signed authorization upload
    await crypto_verify_target(client, target_id, "localhost")

    # Now create scan — should succeed
    scan_resp = await client.post("/api/v1/scans", json={
        "target_id": target_id,
        "mode": "passive",
        "modules": ["recon"],
    })
    assert scan_resp.status_code == 201
    data = scan_resp.json()
    assert data["status"] in ("queued", "running", "completed")


@pytest.mark.asyncio
async def test_audit_log_created_on_scan_queue(client):
    """Audit log entries must be written when a scan is queued."""
    # Create + verify target
    create_resp = await client.post("/api/v1/targets", json={
        "name": "Audit Test",
        "domain": "localhost",
        "allowed_hosts": ["localhost"],
        "allowed_ports": [3000],
        "verification_method": "signed_auth",
    })
    target_id = create_resp.json()["id"]

    await crypto_verify_target(client, target_id, "localhost")

    # Create scan
    await client.post("/api/v1/scans", json={
        "target_id": target_id,
        "mode": "passive",
        "modules": ["recon"],
    })

    # Check audit log
    audit_resp = await client.get(f"/api/v1/audit?target_id={target_id}")
    assert audit_resp.status_code == 200
    actions = [log["action"] for log in audit_resp.json()]
    assert "scan.queued" in actions
    assert "target.verified_signed_auth" in actions
