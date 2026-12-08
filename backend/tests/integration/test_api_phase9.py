"""
Phase 9 integration & unit tests — retest, schedules, false-positive audit,
multi-stack remediation endpoint, and cron scheduler matcher.
"""
from __future__ import annotations

import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.db.session import Base, get_db
from app.main import app
from app.models.finding import AuditLog
from app.workers.scan_tasks import cron_matches
from tests.conftest import crypto_verify_target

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


class _DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>Phase 9 Test App</body></html>")

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def demo_server():
    server = HTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest_asyncio.fixture(autouse=True)
async def setup_db(tmp_path):
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.ZAP_ENABLED = False
    settings.NUCLEI_ENABLED = False
    settings.API_AUTH_ENABLED = True
    settings.API_KEYS = ["test-api-key"]
    settings.ALLOW_INTERNAL_TARGETS = True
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
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": "test-api-key"},
    ) as ac:
        yield ac


async def _register_and_verify_local(client: AsyncClient, url: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(url)
    t = await client.post("/api/v1/targets", json={
        "name": f"{parsed.hostname}:{parsed.port}",
        "domain": parsed.hostname,
        "allowed_hosts": [parsed.hostname],
        "allowed_ips": [parsed.hostname],
        "allowed_ports": [80, 443, parsed.port],
        "allow_internal": True,
        "verification_method": "signed_auth",
    })
    assert t.status_code == 201
    tid = t.json()["id"]
    await crypto_verify_target(client, tid, parsed.hostname)
    return tid


def test_cron_matches():
    dt = datetime(2026, 11, 27, 14, 30, tzinfo=timezone.utc)  # Friday (weekday=4, cron_dow=5)
    assert cron_matches("30 14 * * *", dt) is True
    assert cron_matches("*/15 14 * * 5", dt) is True
    assert cron_matches("0 14 * * *", dt) is False
    assert cron_matches("30 14 * * 1-5", dt) is True
    assert cron_matches("bad cron", dt) is False


@pytest.mark.asyncio
async def test_phase9_retest_finding_status_and_remediation(client, demo_server):
    tid = await _register_and_verify_local(client, demo_server)
    # 1. Run quick-scan
    resp = await client.post("/api/v1/quick-scan", json={
        "url": demo_server,
        "depth": "quick",
        "output_name": "p9-test",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    # 2. Retest clones scan config & queues new scan
    retest_resp = await client.post(f"/api/v1/scans/{scan_id}/retest")
    assert retest_resp.status_code == 201
    new_scan = retest_resp.json()
    assert new_scan["id"] != scan_id
    assert new_scan["target_id"] == resp.json()["target_id"]
    assert new_scan["status"] == "queued"

    # 3. Findings status update (false_positive) + AuditLog + remediation snippets
    findings_resp = await client.get(f"/api/v1/findings?scan_id={scan_id}")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) >= 1
    fid = findings[0]["id"]

    rem_resp = await client.get(f"/api/v1/findings/{fid}/remediation")
    assert rem_resp.status_code == 200
    assert "snippets" in rem_resp.json()

    patch_resp = await client.patch(f"/api/v1/findings/{fid}/status", json={
        "status": "false_positive",
        "false_positive_reason": "Accepted risk on internal dev server",
    })
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "false_positive"
    assert patch_resp.json()["false_positive_reason"] == "Accepted risk on internal dev server"

    async with TestSessionFactory() as db:
        logs = (await db.execute(select(AuditLog).where(AuditLog.action == "finding.status_changed"))).scalars().all()
        assert len(logs) == 1
        assert logs[0].details["new_status"] == "false_positive"


@pytest.mark.asyncio
async def test_phase9_schedules_crud(client, demo_server):
    target_id = await _register_and_verify_local(client, demo_server)

    # Invalid cron rejected at strict Pydantic layer (422)
    bad_resp = await client.post("/api/v1/schedules", json={
        "name": "Bad Cron",
        "target_id": target_id,
        "cron_expression": "every day",
    })
    assert bad_resp.status_code == 422

    # Active schedule without confirmation rejected
    unconf = await client.post("/api/v1/schedules", json={
        "name": "Active Unconfirmed",
        "target_id": target_id,
        "cron_expression": "0 2 * * 1",
        "mode": "active",
        "active_confirmed": False,
    })
    assert unconf.status_code == 400

    # Valid create
    create_resp = await client.post("/api/v1/schedules", json={
        "name": "Nightly Recon",
        "target_id": target_id,
        "cron_expression": "0 2 * * *",
        "mode": "passive",
        "modules": ["recon", "ports"],
    })
    assert create_resp.status_code == 201
    sched = create_resp.json()
    sched_id = sched["id"]
    assert sched["enabled"] is True

    # List
    list_resp = await client.get("/api/v1/schedules")
    assert list_resp.status_code == 200
    assert any(s["id"] == sched_id for s in list_resp.json())

    # Patch (pause)
    patch_resp = await client.patch(f"/api/v1/schedules/{sched_id}", json={"enabled": False})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["enabled"] is False

    # Delete
    del_resp = await client.delete(f"/api/v1/schedules/{sched_id}")
    assert del_resp.status_code == 204

    get_resp = await client.get(f"/api/v1/schedules/{sched_id}")
    assert get_resp.status_code == 404
