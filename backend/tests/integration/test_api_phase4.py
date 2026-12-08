"""
Phase 4 integration tests — tests DAST crawler, active-mode gating,
evidence capture, and out-of-scope link filtering against a local server.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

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


class _DastVulnHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

        if parsed.path == "/search":
            q = qs.get("q", [""])[0]
            self.wfile.write(f"<html><body>Results for: {q}</body></html>".encode())
        elif parsed.path == "/item":
            item_id = qs.get("id", ["1"])[0]
            if "'" in item_id:
                self.wfile.write(b"You have an error in your SQL syntax; check the manual")
            else:
                self.wfile.write(b"<html><body>Item 1</body></html>")
        else:
            self.wfile.write(
                b"<html><body>"
                b"<a href='/search?q=hello'>Search</a>"
                b"<a href='/item?id=1'>Item</a>"
                b"<a href='https://evil.example.com/offscope'>External</a>"
                b"<form method='post' action='/submit'><input name='note'></form>"
                b"</body></html>"
            )

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def local_dast_server():
    server = HTTPServer(("127.0.0.1", 0), _DastVulnHandler)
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
async def test_passive_standard_does_not_run_active_probes(client, local_dast_server):
    tid = await _register_and_verify_local(client, local_dast_server)
    resp = await client.post("/api/v1/quick-scan", json={
        "url": local_dast_server,
        "depth": "standard",
        "output_name": "dast-passive",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    findings = (await client.get(f"/api/v1/findings?scan_id={scan_id}")).json()
    cats = {f["category"] for f in findings}
    assert "csrf" in cats
    assert "xss" not in cats
    assert "sqli" not in cats


@pytest.mark.asyncio
async def test_deep_active_scan_detects_xss_and_sqli(client, local_dast_server):
    tid = await _register_and_verify_local(client, local_dast_server)
    resp = await client.post("/api/v1/quick-scan", json={
        "url": local_dast_server,
        "depth": "deep",
        "output_name": "dast-active",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    findings = (await client.get(f"/api/v1/findings?scan_id={scan_id}")).json()
    cats = {f["category"] for f in findings}
    assert "xss" in cats
    assert "sqli" in cats
