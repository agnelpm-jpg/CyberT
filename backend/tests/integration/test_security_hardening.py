"""
Security regression tests covering the 6 critical/high/medium audit findings:
  1. API authentication (fail closed when missing/invalid/unconfigured)
  2. Ownership verification bypass (quick-scan, api-tests, signed_auth require real proof)
  3. Internal network exposure (/repeat ignores/rejects internal networks; metadata always blocked)
  4. Git scanning SSRF (internal, metadata, credentials, option injection blocked)
  5. DNS rebinding prevention (pinned IP reused by TCP backend without a second DNS lookup)
  6. Production deployment configuration validation (weak/missing secrets rejected)
"""
from __future__ import annotations

import socket
import uuid
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings, settings
from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist, SSRFBlocked, enforce_scope
from app.db.session import Base, get_db
from app.main import app
from app.models.target import Target, TargetStatus

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSessionFactory = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)

VALID_KEY = "super-secret-test-key-0123456789abcdef"


async def override_get_db():
    async with TestSessionFactory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


@pytest_asyncio.fixture(autouse=True)
async def setup_db(tmp_path):
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.API_AUTH_ENABLED = True
    settings.API_KEYS = [VALID_KEY]
    settings.ALLOW_INTERNAL_TARGETS = False
    settings.REPORTS_DIR = str(tmp_path / "reports")
    settings.LOCAL_STORAGE_DIR = str(tmp_path / "storage")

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
async def unauth_client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def auth_client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": VALID_KEY},
    ) as ac:
        yield ac


# ── 1. API Authentication ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_api_requires_valid_key_everywhere(unauth_client, auth_client):
    # Public /health remains accessible
    assert (await unauth_client.get("/health")).status_code == 200

    # Missing key -> 401 across endpoints
    for method, path in [
        ("GET", "/api/v1/targets"),
        ("GET", "/api/v1/scans"),
        ("POST", "/api/v1/quick-scan"),
        ("POST", "/api/v1/api-tests/repeat"),
        ("POST", "/api/v1/code-scans/git"),
        ("GET", "/api/v1/schedules"),
    ]:
        r = await unauth_client.request(method, path)
        assert r.status_code == 401, f"{method} {path} unexpectedly returned {r.status_code}"

    # Wrong key -> 401
    bad = await unauth_client.get("/api/v1/targets", headers={"X-API-Key": "wrong-key"})
    assert bad.status_code == 401

    # Valid Bearer or X-API-Key -> 200
    assert (await auth_client.get("/api/v1/targets")).status_code == 200
    bearer = await unauth_client.get("/api/v1/targets", headers={"Authorization": f"Bearer {VALID_KEY}"})
    assert bearer.status_code == 200


@pytest.mark.asyncio
async def test_api_fails_closed_when_no_keys_configured(unauth_client):
    settings.API_KEYS = []
    r = await unauth_client.get("/api/v1/targets", headers={"X-API-Key": "anything"})
    assert r.status_code == 503


# ── 2. Ownership Verification Bypass Blocked ──────────────────────────────────

@pytest.mark.asyncio
async def test_quick_scan_never_auto_verifies_target(auth_client):
    # Missing `authorized` -> 422 (no default True)
    missing_auth = await auth_client.post("/api/v1/quick-scan", json={
        "url": "https://example.com",
        "depth": "quick",
        "output_name": "test",
    })
    assert missing_auth.status_code == 422

    # Unverified domain -> 403 and persisted target remains PENDING_VERIFICATION
    resp = await auth_client.post("/api/v1/quick-scan", json={
        "url": "https://example.com",
        "depth": "quick",
        "output_name": "test",
        "authorized": True,
    })
    assert resp.status_code == 403

    async with TestSessionFactory() as db:
        t = (await db.execute(select(Target).where(Target.domain == "example.com"))).scalar_one()
        assert t.status == TargetStatus.UNVERIFIED.value
        assert t.verified_at is None


@pytest.mark.asyncio
async def test_signed_auth_verify_requires_uploaded_document(auth_client):
    t = await auth_client.post("/api/v1/targets", json={
        "name": "Example",
        "domain": "example.com",
        "verification_method": "signed_auth",
    })
    tid = t.json()["id"]

    # Calling /verify with signed_auth without uploading a doc must fail
    v = await auth_client.post(f"/api/v1/targets/{tid}/verify", json={"method": "signed_auth"})
    assert v.status_code == 400


@pytest.mark.asyncio
async def test_api_tests_run_requires_verified_target(auth_client):
    t = await auth_client.post("/api/v1/targets", json={
        "name": "Unverified",
        "domain": "example.com",
    })
    tid = t.json()["id"]

    r = await auth_client.post("/api/v1/api-tests/run", json={
        "target_id": tid,
        "target_url": "https://example.com",
        "active_confirmed": True,
    })
    assert r.status_code == 403


# ── 3. Internal Network Exposure Blocked ──────────────────────────────────────

@pytest.mark.asyncio
async def test_repeat_blocks_internal_and_metadata_even_if_allow_internal_passed(auth_client):
    # Attempting to pass unpermitted extra field `allow_internal` is rejected at strict schema layer (422)
    extra_field_resp = await auth_client.post("/api/v1/api-tests/repeat", json={
        "method": "GET",
        "url": "https://example.com/",
        "allow_internal": True,
    })
    assert extra_field_resp.status_code == 422

    for url in [
        "http://127.0.0.1:8000/health",
        "http://localhost:5432/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/",
    ]:
        r = await auth_client.post("/api/v1/api-tests/repeat", json={
            "method": "GET",
            "url": url,
        })
        assert r.status_code == 403, f"Expected 403 for {url}, got {r.status_code}"


def test_metadata_always_blocked_even_when_allow_internal_true():
    scope = ScopeAllowlist(
        allowed_hosts=["metadata.evil.example"],
        allowed_ports={80},
        allow_internal=True,
    )
    with patch("app.core.scope.resolve_host_ips", return_value=["169.254.169.254"]):
        with pytest.raises(SSRFBlocked):
            enforce_scope("http://metadata.evil.example/latest/", scope)

    # IPv4-mapped IPv6 metadata address
    with patch("app.core.scope.resolve_host_ips", return_value=["::ffff:169.254.169.254"]):
        with pytest.raises(SSRFBlocked):
            enforce_scope("http://metadata.evil.example/latest/", scope)


# ── 4. Git Scanning SSRF Blocked ──────────────────────────────────────────────

@pytest.mark.asyncio
async def test_git_scan_blocks_ssrf_credentials_and_option_injection(auth_client):
    for bad_url in [
        "http://127.0.0.1:8000/repo.git",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.20.30.40/internal.git",
        "https://metadata.google.internal/repo.git",
    ]:
        r = await auth_client.post("/api/v1/code-scans/git", json={"git_url": bad_url})
        assert r.status_code == 403, f"Expected 403 for {bad_url}, got {r.status_code}"

    # Credentials & CLI option injection -> 400
    for invalid_url in [
        "https://user:secret@github.com/org/repo.git",
        "-uext::sh -c id",
        "file:///etc/passwd",
    ]:
        r = await auth_client.post("/api/v1/code-scans/git", json={"git_url": invalid_url})
        assert r.status_code == 400, f"Expected 400 for {invalid_url}, got {r.status_code}"


# ── 5. DNS Rebinding Pinning ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_dns_rebinding_connects_only_to_validated_pinned_ip():
    """
    Simulate TTL=0 DNS rebinding:
      First DNS resolution returns public IP 93.184.216.34;
      even if DNS subsequently flips to 127.0.0.1, the TCP transport
      must receive pinned IP 93.184.216.34 directly without a second DNS lookup.
    """
    scope = ScopeAllowlist(allowed_hosts=["rebind.example"], allowed_ports={80}, allow_internal=False)
    dns_answers = iter([
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))],
    ])

    connected_hosts = []

    async def fake_connect_tcp(self, host, port, **kwargs):
        connected_hosts.append((host, port))
        raise OSError("stop-after-capture")

    with (
        patch("app.core.scope.socket.getaddrinfo", side_effect=lambda *a, **k: next(dns_answers)),
        patch("httpcore._backends.anyio.AnyIOBackend.connect_tcp", new=fake_connect_tcp),
    ):
        async with ScopeEnforcingClient(scope, rate_limit_rps=100.0) as client:
            with pytest.raises(Exception):
                await client.get("http://rebind.example/test")

    assert connected_hosts == [("93.184.216.34", 80)]


# ── 6. Production Deployment Configuration Check ──────────────────────────────

def test_production_config_rejects_weak_secrets_and_missing_api_keys():
    weak = Settings(
        APP_ENV="production",
        SECRET_KEY="change_me_in_production_at_least_32_chars",
        API_AUTH_ENABLED=True,
        API_KEYS=["valid-key"],
    )
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        weak.validate_runtime_security()

    no_keys = Settings(
        APP_ENV="production",
        SECRET_KEY="a" * 48,
        API_AUTH_ENABLED=True,
        API_KEYS=[],
    )
    with pytest.raises(RuntimeError, match="API_KEYS"):
        no_keys.validate_runtime_security()

    strong = Settings(
        APP_ENV="production",
        SECRET_KEY="9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c5b4a3210",
        API_AUTH_ENABLED=True,
        API_KEYS=["prod-operator-key"],
    )
    strong.validate_runtime_security()
