"""
Phase 2 integration test — spins up a local intentionally-vulnerable HTTP server
and runs the plug-and-play quick-scan + HTML report endpoint end-to-end.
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


class _VulnHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        origin = self.headers.get("Origin")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Set-Cookie", "session=xyz123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        body = (
            b"<html><body><h1>Local Vulnerable App</h1>"
            b"<a href='/login?next=/admin'>Login</a></body></html>"
        )
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


@pytest.fixture(scope="module")
def local_vuln_server():
    server = HTTPServer(("127.0.0.1", 0), _VulnHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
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


async def _register_and_verify_local(client: AsyncClient, url: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 80
    t = await client.post("/api/v1/targets", json={
        "name": f"{host}:{port}",
        "domain": host,
        "allowed_hosts": [host],
        "allowed_ips": [host],
        "allowed_ports": [80, 443, port],
        "allow_internal": True,
        "verification_method": "signed_auth",
    })
    assert t.status_code == 201
    tid = t.json()["id"]
    await crypto_verify_target(client, tid, host)
    return tid


@pytest.mark.asyncio
async def test_quick_scan_local_target_and_html_report(client, local_vuln_server):
    tid = await _register_and_verify_local(client, local_vuln_server)
    resp = await client.post("/api/v1/quick-scan", json={
        "url": local_vuln_server,
        "depth": "standard",
        "output_name": "local-vuln-test",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "completed"
    assert data["finding_count"] >= 8
    assert data["high_count"] >= 1

    report_resp = await client.get(f"/api/v1/scans/{data['scan_id']}/report")
    assert report_resp.status_code == 200
    assert "CyberT Security Assessment Report" in report_resp.text
    assert "Apache/2.4.49" in report_resp.text
    assert "CWE-" in report_resp.text
