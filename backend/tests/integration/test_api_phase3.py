"""
Phase 3 integration tests — runs PortsModule against a local TCP listener
and verifies scan-to-scan diff API endpoint.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.db.session import Base, get_db
from app.main import app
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


class _BannerHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def local_apache_server():
    server = HTTPServer(("127.0.0.1", 0), _BannerHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()


@pytest_asyncio.fixture(autouse=True)
async def setup_db(tmp_path):
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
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


async def _register_and_verify_local(client: AsyncClient, url: str, port: int) -> str:
    t = await client.post("/api/v1/targets", json={
        "name": f"127.0.0.1:{port}",
        "domain": "127.0.0.1",
        "allowed_hosts": ["127.0.0.1"],
        "allowed_ips": ["127.0.0.1"],
        "allowed_ports": [80, 443, port],
        "allow_internal": True,
        "verification_method": "signed_auth",
    })
    assert t.status_code == 201
    tid = t.json()["id"]
    await crypto_verify_target(client, tid, "127.0.0.1")
    return tid


@pytest.mark.asyncio
async def test_quick_scan_standard_runs_ports_and_cve_lookup(client, local_apache_server):
    url, port = local_apache_server
    tid = await _register_and_verify_local(client, url, port)
    resp = await client.post("/api/v1/quick-scan", json={
        "url": url,
        "depth": "standard",
        "output_name": "ports-test",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "completed"

    findings_resp = await client.get(f"/api/v1/findings?scan_id={data['scan_id']}")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    modules = {f["module"] for f in findings}
    cves = [c for f in findings for c in (f.get("cve_ids") or [])]
    assert "recon" in modules
    assert "ports" in modules
    assert "CVE-2021-41773" in cves


@pytest.mark.asyncio
async def test_scan_diff_endpoint(client, local_apache_server):
    url, port = local_apache_server
    tid = await _register_and_verify_local(client, url, port)
    r1 = await client.post("/api/v1/quick-scan", json={
        "url": url,
        "depth": "quick",
        "output_name": "diff-1",
        "authorized": True,
        "target_id": tid,
    })
    r2 = await client.post("/api/v1/quick-scan", json={
        "url": url,
        "depth": "standard",
        "output_name": "diff-2",
        "authorized": True,
        "target_id": tid,
    })
    s1 = r1.json()["scan_id"]
    s2 = r2.json()["scan_id"]

    diff_resp = await client.get(f"/api/v1/scans/{s2}/diff?previous_scan_id={s1}")
    assert diff_resp.status_code == 200
    diff = diff_resp.json()
    assert diff["new_count"] >= 1
    assert port in diff["new_ports"]
