"""
Phase 8 integration tests — HTML, PDF, SARIF, and JSON export endpoints.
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


class _DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body>Hello</body></html>")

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


@pytest.mark.asyncio
async def test_phase8_pdf_sarif_json_exports(client, demo_server):
    import io
    from urllib.parse import urlparse
    parsed = urlparse(demo_server)
    t = await client.post("/api/v1/targets", json={
        "name": f"{parsed.hostname}:{parsed.port}",
        "domain": parsed.hostname,
        "allowed_hosts": [parsed.hostname],
        "allowed_ips": [parsed.hostname],
        "allowed_ports": [80, 443, parsed.port],
        "allow_internal": True,
        "verification_method": "signed_auth",
    })
    tid = t.json()["id"]
    await crypto_verify_target(client, tid, parsed.hostname)
    resp = await client.post("/api/v1/quick-scan", json={
        "url": demo_server,
        "depth": "quick",
        "output_name": "p8-export",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    pdf_resp = await client.get(f"/api/v1/scans/{scan_id}/report.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    sarif_resp = await client.get(f"/api/v1/scans/{scan_id}/export/sarif")
    assert sarif_resp.status_code == 200
    assert sarif_resp.json()["version"] == "2.1.0"

    json_resp = await client.get(f"/api/v1/scans/{scan_id}/export/json")
    assert json_resp.status_code == 200
    items = json_resp.json()
    assert len(items) >= 1
    assert items[0]["asvs_refs"]
    assert items[0]["nist_controls"]
    assert items[0]["risk_score"] is not None
