"""
Phase 5 integration tests — zip upload intake (SAST + Secrets + SCA with redaction),
zip-slip protection, and live JS library fingerprinting.
"""
from __future__ import annotations

import io
import threading
import zipfile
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


class _JSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<html><head><script src='/static/jquery-3.4.1.min.js'></script></head>"
            b"<body>Hello</body></html>"
        )

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def local_js_server():
    server = HTTPServer(("127.0.0.1", 0), _JSHandler)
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
async def test_zip_code_scan_detects_sast_redacted_secret_and_sca(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "import os\nAWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\neval(input())\n")
        zf.writestr("requirements.txt", "pyyaml==5.3.1\n")
    buf.seek(0)

    resp = await client.post(
        "/api/v1/code-scans/zip",
        files={"file": ("sample.zip", buf, "application/zip")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "completed"
    assert data["finding_count"] >= 3

    findings = (await client.get(f"/api/v1/findings?scan_id={data['scan_id']}")).json()
    cats = {f["category"] for f in findings}
    assert "sast" in cats
    assert "secret" in cats
    assert "vulnerable-dependency" in cats
    # Secret must not be stored in plaintext anywhere in findings
    assert "AKIAIOSFODNN7EXAMPLE" not in str(findings)


@pytest.mark.asyncio
async def test_zip_slip_blocked(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    buf.seek(0)

    resp = await client.post(
        "/api/v1/code-scans/zip",
        files={"file": ("evil.zip", buf, "application/zip")},
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_live_js_fingerprinting_via_quick_scan(client, local_js_server):
    from urllib.parse import urlparse
    parsed = urlparse(local_js_server)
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
        "url": local_js_server,
        "depth": "standard",
        "output_name": "js-fp-test",
        "authorized": True,
        "target_id": tid,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]
    findings = (await client.get(f"/api/v1/findings?scan_id={scan_id}")).json()
    cats = {f["category"] for f in findings}
    assert "outdated-js-library" in cats
