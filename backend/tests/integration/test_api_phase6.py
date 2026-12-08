"""
Phase 6 integration tests — Request Repeater (with SSRF/scope check),
Safe Fuzzer, Rate-Limit Detection, Token Entropy, and Role-Based AuthZ Matrix (IDOR/BOLA).
"""
from __future__ import annotations

import json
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


class _ApiVulnHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/api/orders/1":
            # Broken Object Level Authorization: returns same data regardless of user token
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"order_id": 1, "owner": "alice", "total": 99.50}')
        elif parsed.path == "/api/search":
            limit = qs.get("limit", ["10"])[0]
            if limit == "-1" or limit == "not-an-int":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"Traceback (most recent call last): ValueError")
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"items": []}')
        else:
            # /api/login — no rate limiting
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status": "ok"}')

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def local_api_server():
    server = HTTPServer(("127.0.0.1", 0), _ApiVulnHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.API_AUTH_ENABLED = True
    settings.API_KEYS = ["test-api-key"]
    settings.ALLOW_INTERNAL_TARGETS = True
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
async def test_repeater_blocks_ssrf_and_replays_local(client, local_api_server):
    # Metadata SSRF always blocked
    blocked_meta = await client.post("/api/v1/api-tests/repeat", json={
        "method": "GET",
        "url": "http://169.254.169.254/latest/meta-data/",
    })
    assert blocked_meta.status_code == 403

    # Internal loopback blocked without verified internal target_id
    blocked_local = await client.post("/api/v1/api-tests/repeat", json={
        "method": "GET",
        "url": f"{local_api_server}/api/orders/1",
    })
    assert blocked_local.status_code == 403

    # Replay succeeds only when bound to a verified internal target
    tid = await _register_and_verify_local(client, local_api_server)
    ok = await client.post("/api/v1/api-tests/repeat", json={
        "method": "GET",
        "url": f"{local_api_server}/api/orders/1",
        "target_id": tid,
    })
    assert ok.status_code == 200
    assert ok.json()["status_code"] == 200


@pytest.mark.asyncio
async def test_api_test_run_detects_fuzz_ratelimit_entropy_and_idor(client, local_api_server):
    tid = await _register_and_verify_local(client, local_api_server)

    # Requires active_confirmed=True
    unconfirmed = await client.post("/api/v1/api-tests/run", json={
        "target_id": tid,
        "target_url": local_api_server,
        "active_confirmed": False,
    })
    assert unconfirmed.status_code == 400

    resp = await client.post("/api/v1/api-tests/run", json={
        "target_id": tid,
        "target_url": local_api_server,
        "endpoints": [{"method": "GET", "url": f"{local_api_server}/api/search", "query_params": {"limit": "10"}}],
        "rate_limit_url": f"{local_api_server}/api/login",
        "rate_limit_burst": 5,
        "sample_tokens": ["10001", "10002", "10003"],
        "authz_matrix": {
            "role_a_headers": {"Authorization": "Bearer userA"},
            "role_b_headers": {"Authorization": "Bearer userB"},
            "object_urls": [f"{local_api_server}/api/orders/1"],
        },
        "active_confirmed": True,
    })
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    findings = (await client.get(f"/api/v1/findings?scan_id={scan_id}")).json()
    cats = {f["category"] for f in findings}
    assert "api-error-handling" in cats
    assert "missing-rate-limit" in cats
    assert "weak-token-entropy" in cats
    assert "idor-bola" in cats
    assert "broken-authz" in cats
