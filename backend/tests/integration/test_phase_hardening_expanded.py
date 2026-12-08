"""
Comprehensive Phase 1–6 verification suite covering:
  - Auth lifecycle (users, bcrypt-sha256, session cookies + CSRF, lockout, hashed/rotating/expiring API keys, RBAC & ownership isolation)
  - Target lifecycle states (unverified, pending, verified, expired, revoked) & real Ed25519 signed authorization vs dummy PDF rejection
  - Strict input validation (extra=forbid, StrictBool/StrictInt, obfuscated IPs, error envelope, security response headers)
  - Archive & storage safety (ZIP bomb compression ratio, symlink inside ZIP, non-ZIP magic bytes, StoragePathError traversal)
  - SSRF loopback egress proxy & socket TLS IP-pinning
  - Docker-only heavy rate-limit burst containment
  - Partial scan failure preservation (`partially_completed`) + Alembic upgrade head check
"""
from __future__ import annotations

import asyncio
import io
import json
import socket
import stat
import subprocess
import sys
import threading
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.egress_proxy import LoopbackEgressProxy
from app.core.ownership import generate_ed25519_keypair, sign_authorization_envelope
from app.core.passwords import generate_api_key, hash_secret_token
from app.core.scope import ScopeAllowlist, SSRFBlocked, enforce_scope
from app.db.session import Base, get_db
from app.main import app
from app.models.auth import ApiKeyRecord
from app.models.finding import Finding
from app.models.scan import Scan, ScanStatus
from app.models.target import Target, TargetStatus
from app.modules import BaseModule, registry
from app.modules.base import RawFinding
from app.modules.recon import ReconModule
from app.services.scan_runner import execute_scan_with_session
from app.services.storage import StoragePathError, StorageService
from tests.conftest import crypto_verify_target

TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSessionFactory = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)

ADMIN_KEY = "cybert-admin-key-0123456789abcdef012345"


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
    settings.APP_ENV = "production"
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.ZAP_ENABLED = False
    settings.NUCLEI_ENABLED = False
    settings.API_AUTH_ENABLED = True
    settings.API_KEYS = [ADMIN_KEY]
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
async def admin_client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
        headers={"X-API-Key": ADMIN_KEY},
    ) as ac:
        yield ac


@pytest_asyncio.fixture
async def anon_client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


# ── 1. Auth, Session, API Key Hashing/Rotation & RBAC ─────────────────────────

@pytest.mark.asyncio
async def test_session_auth_csrf_lockout_and_rbac_isolation(admin_client, anon_client):
    # Create two users: operator_a and viewer_b
    r_u1 = await admin_client.post("/api/v1/auth/users", json={
        "username": "operator_a",
        "password": "StrongPassword!123",
        "role": "operator",
    })
    assert r_u1.status_code == 201

    r_u2 = await admin_client.post("/api/v1/auth/users", json={
        "username": "operator_b",
        "password": "StrongPassword!456",
        "role": "operator",
    })
    assert r_u2.status_code == 201

    r_v = await admin_client.post("/api/v1/auth/users", json={
        "username": "viewer_user",
        "password": "StrongPassword!789",
        "role": "viewer",
    })
    assert r_v.status_code == 201

    # Failed login attempts trigger lockout (429)
    for _ in range(5):
        bad_login = await anon_client.post("/api/v1/auth/login", json={
            "username": "operator_a",
            "password": "wrong-password",
        })
        assert bad_login.status_code == 401
    locked = await anon_client.post("/api/v1/auth/login", json={
        "username": "operator_a",
        "password": "StrongPassword!123",
    })
    assert locked.status_code == 429

    # Fresh operator_b login issues HttpOnly session cookie + CSRF token
    login_b = await anon_client.post("/api/v1/auth/login", json={
        "username": "operator_b",
        "password": "StrongPassword!456",
    })
    assert login_b.status_code == 200
    csrf_b = login_b.json()["csrf_token"]
    cookie_b = login_b.cookies.get(settings.SESSION_COOKIE_NAME)
    assert cookie_b

    # State change via session cookie WITHOUT X-CSRF-Token is blocked (403)
    no_csrf = await anon_client.post(
        "/api/v1/targets",
        json={"name": "OpB Target", "domain": "opb.example.com"},
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
    )
    assert no_csrf.status_code == 403

    # With X-CSRF-Token succeeds
    t_b = await anon_client.post(
        "/api/v1/targets",
        json={"name": "OpB Target", "domain": "opb.example.com"},
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
        headers={"X-CSRF-Token": csrf_b},
    )
    assert t_b.status_code == 201
    b_tid = t_b.json()["id"]

    # Viewer login cannot create target (403) and cannot see operator_b's target (403)
    login_v = await anon_client.post("/api/v1/auth/login", json={
        "username": "viewer_user",
        "password": "StrongPassword!789",
    })
    csrf_v = login_v.json()["csrf_token"]
    cookie_v = login_v.cookies.get(settings.SESSION_COOKIE_NAME)

    v_create = await anon_client.post(
        "/api/v1/targets",
        json={"name": "No", "domain": "nope.example.com"},
        cookies={settings.SESSION_COOKIE_NAME: cookie_v},
        headers={"X-CSRF-Token": csrf_v},
    )
    assert v_create.status_code == 403

    v_read_b = await anon_client.get(
        f"/api/v1/targets/{b_tid}",
        cookies={settings.SESSION_COOKIE_NAME: cookie_v},
    )
    assert v_read_b.status_code == 403

    # Logout invalidates session cookie
    await anon_client.post(
        "/api/v1/auth/logout",
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
        headers={"X-CSRF-Token": csrf_b},
    )
    after_logout = await anon_client.get(
        "/api/v1/auth/me",
        cookies={settings.SESSION_COOKIE_NAME: cookie_b},
    )
    assert after_logout.status_code == 401


@pytest.mark.asyncio
async def test_api_key_hashed_storage_rotation_and_expiry(admin_client, anon_client):
    r = await admin_client.post("/api/v1/auth/api-keys", json={
        "name": "ci-runner",
        "role": "operator",
        "ttl_days": 30,
    })
    assert r.status_code == 201
    key_id = r.json()["id"]
    raw_key = r.json()["raw_key"]
    assert raw_key.startswith("cybert_")

    # Verify raw key is NOT stored in plaintext in DB
    async with TestSessionFactory() as db:
        rec = await db.get(ApiKeyRecord, uuid.UUID(key_id))
        assert rec is not None
        assert rec.key_hash != raw_key
        assert rec.key_hash == hash_secret_token(raw_key)

    # New key authenticates
    me = await anon_client.get("/api/v1/auth/me", headers={"X-API-Key": raw_key})
    assert me.status_code == 200

    # Rotate key -> old key stops working immediately, new key works
    rot = await admin_client.post(f"/api/v1/auth/api-keys/{key_id}/rotate")
    assert rot.status_code == 200
    rotated_raw = rot.json()["raw_key"]
    assert rotated_raw != raw_key

    assert (await anon_client.get("/api/v1/auth/me", headers={"X-API-Key": raw_key})).status_code == 401
    assert (await anon_client.get("/api/v1/auth/me", headers={"X-API-Key": rotated_raw})).status_code == 200

    # Expire key -> rejected 401
    rot_id = rot.json()["id"]
    async with TestSessionFactory() as db:
        rec2 = await db.get(ApiKeyRecord, uuid.UUID(rot_id))
        rec2.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
        await db.commit()
    assert (await anon_client.get("/api/v1/auth/me", headers={"X-API-Key": rotated_raw})).status_code == 401


# ── 2. Target Verification Lifecycle & Crypto Signed Auth ─────────────────────

@pytest.mark.asyncio
async def test_target_verification_lifecycle_expiry_revoke_and_tamper(admin_client):
    t = await admin_client.post("/api/v1/targets", json={
        "name": "Crypto Target",
        "domain": "example.org",
        "verification_method": "signed_auth",
    })
    assert t.status_code == 201
    assert t.json()["status"] == "unverified"
    tid = t.json()["id"]

    # Arbitrary non-PDF bytes masquerading as .pdf rejected 400
    spoof = await admin_client.post(
        f"/api/v1/targets/{tid}/auth-doc",
        files={"file": ("evil.pdf", io.BytesIO(b"<script>alert(1)</script>"), "application/pdf")},
    )
    assert spoof.status_code == 400

    # Valid PDF evidence leaves target strictly PENDING (not verified!)
    valid_pdf = await admin_client.post(
        f"/api/v1/targets/{tid}/auth-doc",
        files={"file": ("evidence.pdf", io.BytesIO(b"%PDF-1.4\nSigned approval"), "application/pdf")},
    )
    assert valid_pdf.status_code == 200
    assert valid_pdf.json()["status"] == "pending"
    assert valid_pdf.json()["crypto_verified"] is False

    # Scanning a PENDING target must still fail 403
    blocked_scan = await admin_client.post("/api/v1/scans", json={
        "target_id": tid,
        "mode": "passive",
        "modules": ["recon"],
    })
    assert blocked_scan.status_code == 403

    # Tampered cryptographic envelope rejected 400
    priv_pem, pub_pem = generate_ed25519_keypair()
    await admin_client.post("/api/v1/auth/signers", json={
        "key_id": "signer-alpha",
        "name": "Client Security",
        "public_key_pem": pub_pem,
    })
    env = sign_authorization_envelope(
        key_id="signer-alpha",
        private_key_pem=priv_pem,
        target_domain="example.org",
        target_id=tid,
    )
    tampered = dict(env)
    tampered["target_domain"] = "other.org"
    bad_sig = await admin_client.post(
        f"/api/v1/targets/{tid}/auth-doc",
        files={"file": ("auth.cauth", io.BytesIO(json.dumps(tampered).encode()), "application/json")},
    )
    assert bad_sig.status_code == 400

    # Valid signed envelope verifies cleanly
    good = await admin_client.post(
        f"/api/v1/targets/{tid}/auth-doc",
        files={"file": ("auth.cauth", io.BytesIO(json.dumps(env).encode()), "application/json")},
    )
    assert good.status_code == 200
    assert good.json()["status"] == "verified"
    assert good.json()["crypto_verified"] is True

    # Expire verification -> scan transitions target to EXPIRED and rejects 403
    async with TestSessionFactory() as db:
        target_row = await db.get(Target, uuid.UUID(tid))
        target_row.verification_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db.commit()

    exp_scan = await admin_client.post("/api/v1/scans", json={
        "target_id": tid,
        "mode": "passive",
        "modules": ["recon"],
    })
    assert exp_scan.status_code == 403
    assert (await admin_client.get(f"/api/v1/targets/{tid}")).json()["status"] == "expired"

    # Re-verify then revoke signer key -> subsequent signed auth rejected 400
    r_sig = await admin_client.post("/api/v1/auth/signers", json={
        "key_id": "signer-revoke-test",
        "name": "Temp Signer",
        "public_key_pem": pub_pem,
    })
    assert r_sig.status_code == 201
    signer_uuid = r_sig.json()["id"]
    assert (await admin_client.delete(f"/api/v1/auth/signers/{signer_uuid}")).status_code == 204
    rev_env = sign_authorization_envelope(
        key_id="signer-revoke-test",
        private_key_pem=priv_pem,
        target_domain="example.org",
        target_id=tid,
    )
    assert (await admin_client.post(
        f"/api/v1/targets/{tid}/auth-doc",
        files={"file": ("auth.cauth", io.BytesIO(json.dumps(rev_env).encode()), "application/json")},
    )).status_code == 400

    # Re-verify then explicitly revoke -> blocks further scans & verification
    await crypto_verify_target(admin_client, tid, "example.org")
    rev = await admin_client.post(f"/api/v1/targets/{tid}/revoke", json={"reason": "Engagement ended"})
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"
    assert (await admin_client.post("/api/v1/scans", json={
        "target_id": tid,
        "mode": "passive",
        "modules": ["recon"],
    })).status_code == 403


# ── 3. Strict Input Validation, Error Envelope & Security Headers ─────────────

@pytest.mark.asyncio
async def test_strict_validation_headers_and_error_envelope(admin_client):
    # Extra unknown field rejected (`extra="forbid"`)
    extra = await admin_client.post("/api/v1/targets", json={
        "name": "Strict",
        "domain": "example.org",
        "unexpected_field": 123,
    })
    assert extra.status_code == 422
    assert extra.json()["error"]["code"] == "validation_error"
    assert "request_id" in extra.json()["error"]
    assert extra.headers.get("x-content-type-options") == "nosniff"
    assert extra.headers.get("x-frame-options") == "DENY"
    assert "strict-transport-security" in extra.headers

    # Non-strict bool coercion rejected on quick-scan (`"true"` string instead of bool)
    coerce_bool = await admin_client.post("/api/v1/quick-scan", json={
        "url": "https://example.org",
        "authorized": "true",
    })
    assert coerce_bool.status_code == 422

    # Obfuscated decimal / hex / octal / shorthand IP blocked in validator (422) and scope
    for obf in ("http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/"):
        r = await admin_client.post("/api/v1/api-tests/repeat", json={
            "method": "GET",
            "url": obf,
        })
        assert r.status_code == 422

    from app.core.scope import ScopeViolation
    scope = ScopeAllowlist(allowed_hosts=["2130706433", "0x7f000001", "example.org"], allowed_ports={21, 80}, allow_internal=False)
    with pytest.raises(SSRFBlocked):
        enforce_scope("http://2130706433/", scope)
    with pytest.raises(ScopeViolation):
        enforce_scope("ftp://example.org/", scope)


# ── 4. Archive Bomb/Symlink & Storage Path Traversal ──────────────────────────

@pytest.mark.asyncio
async def test_zip_bomb_symlink_non_zip_and_storage_traversal(admin_client):
    # Non-ZIP magic bytes
    bad_zip = await admin_client.post(
        "/api/v1/code-scans/zip",
        files={"file": ("notazip.zip", io.BytesIO(b"MZ_FAKE_EXECUTABLE"), "application/zip")},
    )
    assert bad_zip.status_code == 400

    # Symlink entry inside ZIP blocked
    sym_buf = io.BytesIO()
    with zipfile.ZipFile(sym_buf, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.create_system = 3
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    sym_buf.seek(0)
    r_sym = await admin_client.post(
        "/api/v1/code-scans/zip",
        files={"file": ("sym.zip", sym_buf, "application/zip")},
    )
    assert r_sym.status_code == 400

    # Compression ratio ZIP bomb rejected (2 MB all-zero file compressed with DEFLATED is >1000:1)
    settings.MAX_ZIP_RATIO = 50
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"\x00" * (2 * 1024 * 1024))
    bomb_buf.seek(0)
    r_bomb = await admin_client.post(
        "/api/v1/code-scans/zip",
        files={"file": ("bomb.zip", bomb_buf, "application/zip")},
    )
    assert r_bomb.status_code == 400

    # Storage path traversal rejected
    storage = StorageService()
    with pytest.raises(StoragePathError):
        storage.put_bytes("../../etc/cron.d/evil", b"x")
    with pytest.raises(StoragePathError):
        storage.get_bytes("/etc/passwd")


# ── 5. SSRF Pinning in Recon TLS & Egress Proxy ───────────────────────────────

@pytest.mark.asyncio
async def test_loopback_egress_proxy_blocks_ssrf_and_recon_tls_pins_ip():
    scope = ScopeAllowlist(allowed_hosts=["example.org"], allowed_ports={80, 443}, allow_internal=False)
    async with LoopbackEgressProxy(scope) as proxy_url:
        host, port_s = proxy_url.replace("http://", "").split(":")
        reader, writer = await __import__("asyncio").open_connection(host, int(port_s))
        writer.write(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        await writer.drain()
        resp = await reader.read(256)
        writer.close()
        assert b"403" in resp

    recon = ReconModule()
    connected = []

    class _FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_create_conn(addr, timeout=10):
        connected.append(addr)
        raise OSError("stop")

    with patch("app.modules.recon.socket.create_connection", side_effect=fake_create_conn):
        recon._python_tls_check(
            "rebind.example",
            443,
            "https://rebind.example",
            pinned_ip="93.184.216.34",
            allow_internal=False,
        )
    assert connected == [("93.184.216.34", 443)]

    # Calling _python_tls_check without pinned_ip must resolve & block internal IPs safely
    with patch("app.modules.recon.resolve_host_ips", return_value=["127.0.0.1"]):
        with pytest.raises(SSRFBlocked):
            recon._python_tls_check("internal-rebind.example", 443, "https://internal-rebind.example", allow_internal=False)


# ── 6. Docker-Only Stress Test Containment & Partial Failure Reliability ──────

@pytest.mark.asyncio
async def test_docker_only_burst_containment_and_partial_failure_scan(admin_client):
    settings.ALLOW_INTERNAL_TARGETS = True

    class _LocalOkHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>Ok</body></html>")

        def log_message(self, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), _LocalOkHandler)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        resp_t = await admin_client.post("/api/v1/targets", json={
            "name": "Local Box",
            "domain": "127.0.0.1",
            "allowed_hosts": ["127.0.0.1"],
            "allowed_ips": ["127.0.0.1"],
            "allowed_ports": [80, 443, srv.server_address[1]],
            "allow_internal": True,
            "verification_method": "signed_auth",
        })
        tid = resp_t.json()["id"]
        await crypto_verify_target(admin_client, tid, "127.0.0.1")

        # Heavy burst blocked outside Docker (403)
        settings.CYBERT_CONTAINER = False
        blocked = await admin_client.post("/api/v1/api-tests/run", json={
            "target_id": tid,
            "target_url": url,
            "rate_limit_url": url,
            "rate_limit_burst": 40,
            "active_confirmed": True,
        })
        assert blocked.status_code == 403

        # Allowed inside Docker (`CYBERT_CONTAINER=True`)
        settings.CYBERT_CONTAINER = True
        allowed = await admin_client.post("/api/v1/api-tests/run", json={
            "target_id": tid,
            "target_url": url,
            "rate_limit_url": url,
            "rate_limit_burst": 20,
            "active_confirmed": True,
        })
        assert allowed.status_code == 200

        # Partial failure resilience: register temporary crashing module alongside `recon`
        class _FailingModule(BaseModule):
            name = "test_crash_mod"

            def can_run(self, mode: str) -> bool:
                return True

            def run(self, target_url, scope, mode, config):
                raise RuntimeError("Simulated scanner crash")

        registry._modules["test_crash_mod"] = _FailingModule
        try:
            async with TestSessionFactory() as db:
                t_row = await db.get(Target, uuid.UUID(tid))
                s_row = Scan(
                    target_id=t_row.id,
                    mode="passive",
                    modules=["recon", "test_crash_mod"],
                    config={"target_url": url, "depth": "quick"},
                    status=ScanStatus.QUEUED.value,
                )
                db.add(s_row)
                await db.flush()
                persisted = await execute_scan_with_session(db, s_row, t_row, actor="pytest")
                assert s_row.status == ScanStatus.PARTIALLY_COMPLETED.value
                assert len(persisted) >= 1
                assert s_row.module_results["recon"]["status"] == "completed"
                assert s_row.module_results["test_crash_mod"]["status"] == "failed"

                # Findings filter & sort endpoint works cleanly
                f_filtered = await admin_client.get(
                    f"/api/v1/findings?scan_id={s_row.id}&module=recon&sort_by=severity&sort_order=asc"
                )
                assert f_filtered.status_code == 200
                assert len(f_filtered.json()) >= 1

                # Report reflects partially_completed notice cleanly
                html_rep = await admin_client.get(f"/api/v1/scans/{s_row.id}/report")
                assert html_rep.status_code == 200
                assert "PARTIALLY COMPLETED" in html_rep.text
                assert "Every Website Has Secrets" in html_rep.text
        finally:
            registry._modules.pop("test_crash_mod", None)
    finally:
        srv.shutdown()


# ── 7. Alembic Migration Smoke Check ──────────────────────────────────────────

def test_alembic_upgrade_head_on_clean_db(tmp_path):
    backend_dir = Path(__file__).resolve().parents[2]
    db_file = tmp_path / "alembic_verify.db"
    alembic_home = tmp_path / "alembic_home"
    alembic_home.mkdir()
    env = {
        "PATH": str(Path(sys.executable).parent),
        "CYBERT_HOME": str(alembic_home),
        "DATABASE_URL": f"sqlite+aiosqlite:///{db_file}",
    }
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr + res.stdout
    assert db_file.exists()


# ── 8. Seamless Docker Entrypoint, Sandbox & Binary Discovery Checks ─────────

def test_docker_bootstrap_requirements_and_binary_discovery(tmp_path, monkeypatch):
    import stat
    from scripts.docker_api_entrypoint import ensure_bootstrap_api_key
    from app import cli as cli_mod
    from app.services.cve_lookup import lookup_cves_local

    backend_dir = Path(__file__).resolve().parents[2]
    req_text = (backend_dir / "requirements.txt").read_text(encoding="utf-8")
    assert "sqlalchemy[asyncio]==" in req_text
    assert "greenlet>=" in req_text

    # Ensure nmap-style service product names resolve to CVEs accurately
    assert any(r.cve_id == "CVE-2021-41773" for r in lookup_cves_local("Apache httpd", "2.4.49"))
    assert any(r.cve_id == "CVE-2022-0543" for r in lookup_cves_local("Redis key-value store", "6.0.9"))
    assert any(r.cve_id == "CVE-2024-6387" for r in lookup_cves_local("OpenSSH", "9.6p1 Ubuntu"))

    # 1. Explicit API_KEYS passes through untouched without writing file
    home = tmp_path / "cybert_docker"
    assert ensure_bootstrap_api_key(home, "custom_key_1,custom_key_2") == "custom_key_1,custom_key_2"
    assert not (home / "bootstrap.api_key").exists()

    # 2. Empty API_KEYS generates persistent 0600 random key and reuses it across restarts
    first_key = ensure_bootstrap_api_key(home, "")
    assert first_key.startswith("cybert_") and len(first_key) >= 40
    key_file = home / "bootstrap.api_key"
    assert key_file.exists()
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert ensure_bootstrap_api_key(home, "") == first_key

    # 3. _find_host_binary('testssl.sh') detects Debian/Ubuntu `/usr/bin/testssl` name
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir()
    testssl_exec = bin_dir / "testssl"
    testssl_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    testssl_exec.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    assert cli_mod._find_host_binary("testssl.sh") == str(testssl_exec)


def test_docker_ratelimit_target_health_bypasses_counter():
    import httpx
    from scripts import docker_ratelimit_target as rl_target

    rl_target._HITS.clear()
    original_threshold = rl_target._THRESHOLD
    rl_target._THRESHOLD = 2
    srv = HTTPServer(("127.0.0.1", 0), rl_target._TargetHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Healthchecks must never consume the rate-limit budget
        for _ in range(5):
            r_health = httpx.get(f"http://127.0.0.1:{port}/health", timeout=2.0)
            assert r_health.status_code == 200
        # Normal target requests trigger 429 cleanly after threshold (2)
        codes = [httpx.get(f"http://127.0.0.1:{port}/", timeout=2.0).status_code for _ in range(4)]
        assert codes == [200, 200, 429, 429]
    finally:
        srv.shutdown()
        rl_target._THRESHOLD = original_threshold
        rl_target._HITS.clear()


@pytest.mark.asyncio
async def test_legacy_sqlite_db_auto_upgrades_on_init_db(tmp_path):
    """Pre-hardening ~/.cybert/cybert.db schemas upgrade cleanly without losing existing data."""
    import sqlite3
    from app.db import session as db_session

    legacy_db = tmp_path / "legacy_cybert.db"
    # Create an exact pre-hardening 0001-style SQLite database without new columns
    with sqlite3.connect(legacy_db) as raw:
        raw.executescript(
            """
            CREATE TABLE targets (
                id CHAR(32) PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                domain VARCHAR(255) NOT NULL,
                description TEXT,
                allowed_hosts JSON NOT NULL DEFAULT '[]',
                allowed_ips JSON NOT NULL DEFAULT '[]',
                allowed_ports JSON NOT NULL DEFAULT '[]',
                allow_internal BOOLEAN NOT NULL DEFAULT 0,
                status VARCHAR(50) NOT NULL DEFAULT 'pending_verification',
                verification_method VARCHAR(50),
                verification_token VARCHAR(255),
                verified_at DATETIME,
                auth_document_ref VARCHAR(512),
                rate_limit_rps FLOAT,
                asset_criticality INTEGER NOT NULL DEFAULT 3,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE scans (
                id CHAR(32) PRIMARY KEY,
                target_id CHAR(32) NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
                mode VARCHAR(20) NOT NULL DEFAULT 'passive',
                modules JSON NOT NULL DEFAULT '[]',
                config JSON NOT NULL DEFAULT '{}',
                active_confirmed BOOLEAN NOT NULL DEFAULT 0,
                active_confirmed_at DATETIME,
                status VARCHAR(30) NOT NULL DEFAULT 'queued',
                celery_task_id VARCHAR(255),
                error_message TEXT,
                queued_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                started_at DATETIME,
                completed_at DATETIME,
                finding_count INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                previous_scan_id CHAR(32)
            );
            CREATE TABLE findings (
                id CHAR(32) PRIMARY KEY,
                scan_id CHAR(32) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                target_id CHAR(32) NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
                module VARCHAR(50) NOT NULL,
                source_tool VARCHAR(100),
                title VARCHAR(512) NOT NULL,
                category VARCHAR(100) NOT NULL,
                severity_raw VARCHAR(20) NOT NULL,
                cwe_ids JSON NOT NULL DEFAULT '[]',
                cve_ids JSON NOT NULL DEFAULT '[]',
                owasp_top10 VARCHAR(10),
                nist_controls JSON NOT NULL DEFAULT '[]',
                asvs_refs JSON NOT NULL DEFAULT '[]',
                url TEXT,
                param VARCHAR(255),
                file_path TEXT,
                line_number INTEGER,
                port INTEGER,
                confirmed BOOLEAN NOT NULL DEFAULT 0,
                exploitability_score FLOAT,
                exposure_score FLOAT,
                asset_criticality INTEGER,
                cvss_score FLOAT,
                epss_score FLOAT,
                kev_listed BOOLEAN NOT NULL DEFAULT 0,
                risk_score FLOAT,
                status VARCHAR(30) NOT NULL DEFAULT 'open',
                false_positive_reason TEXT,
                remediation_summary TEXT,
                remediation_references JSON NOT NULL DEFAULT '[]',
                raw_output TEXT,
                dedup_key VARCHAR(512),
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE audit_logs (
                id CHAR(32) PRIMARY KEY,
                scan_id CHAR(32),
                target_id CHAR(32),
                action VARCHAR(100) NOT NULL,
                actor VARCHAR(255) NOT NULL DEFAULT 'system',
                details JSON NOT NULL DEFAULT '{}',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE scan_schedules (
                id CHAR(32) PRIMARY KEY,
                target_id CHAR(32) NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
                name VARCHAR(255) NOT NULL,
                cron_expression VARCHAR(100) NOT NULL,
                mode VARCHAR(20) NOT NULL DEFAULT 'passive',
                modules JSON NOT NULL DEFAULT '[]',
                config JSON NOT NULL DEFAULT '{}',
                active_confirmed BOOLEAN NOT NULL DEFAULT 0,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                last_run_at DATETIME,
                next_run_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO targets (id, name, domain, status)
            VALUES ('11111111111111111111111111111111', 'Legacy Site', 'legacy.example.com', 'pending_verification');
            """
        )

    orig_url = settings.DATABASE_URL
    orig_engine = db_session.engine
    orig_factory = db_session.AsyncSessionFactory
    new_url = f"sqlite+aiosqlite:///{legacy_db}"
    new_engine = db_session._make_engine(new_url)
    try:
        settings.DATABASE_URL = new_url
        db_session.engine = new_engine
        db_session.AsyncSessionFactory = db_session.async_sessionmaker(
            new_engine, class_=AsyncSession, expire_on_commit=False
        )
        await db_session.init_db()
        # Running init_db twice must stay 100% idempotent
        await db_session.init_db()

        async with db_session.AsyncSessionFactory() as db:
            res = await db.execute(select(Target).where(Target.domain == "legacy.example.com"))
            row = res.scalar_one()
            assert row.status == "pending"
            assert row.owner_id is None
            assert row.crypto_verified is False
            assert row.verification_evidence == {}
    finally:
        await new_engine.dispose()
        settings.DATABASE_URL = orig_url
        db_session.engine = orig_engine
        db_session.AsyncSessionFactory = orig_factory


@pytest.mark.asyncio
async def test_max_mode_all_engines_post_xss_exposed_files_sri_and_docker_burst(tmp_path):
    """Verify `--depth max` executes all 6 engines, new DAST/Code checks, and Docker burst > 15."""
    from urllib.parse import parse_qs, urlparse
    from click.testing import CliRunner
    from app import cli as cli_mod
    from app.db import session as db_session
    from app.modules import resolve_depth_plan
    from app.modules.api_test import ApiTestModule
    from app.core.scope import ScopeAllowlist
    from scripts import docker_ratelimit_target as rl_target

    mods, mode = resolve_depth_plan("max")
    assert mode == "active"
    assert mods == ["recon", "ports", "dast", "code", "sandbox", "api_test"]

    class _MaxVulnHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            p = urlparse(self.path)
            if p.path == "/.git/HEAD":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ref: refs/heads/main\n")
            elif p.path == "/.env":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"APP_KEY=supersecretkeyvalue123\n")
            elif p.path == "/phpinfo.php" or p.path == "/openapi.json" or p.path == "/swagger.json":
                # Simulated SPA HTML 200 fallback MUST NOT trigger false positives
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>SPA Shell</body></html>")
            elif p.path == "/q":
                self.send_response(500)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Traceback (most recent call last): ZeroDivisionError")
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"<html><head>"
                    b"<script src='https://cdn.example.net/bundle.js'></script>"
                    b"<script>const AWS='AKIAIOSFODNN7EXAMPLE';</script>"
                    b"</head><body>"
                    b"<a href='/q?id=1'>Q</a>"
                    b"<form method='post' action='/post-xss'><input name='comment'></form>"
                    b"</body></html>"
                )

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(ln).decode("utf-8", errors="ignore")
            vals = parse_qs(raw)
            comment = vals.get("comment", [""])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(f"<html><body>Posted: {comment}</body></html>".encode("utf-8"))

        def log_message(self, *args):
            return

    class _QuietHTTP(HTTPServer):
        def handle_error(self, request, client_address):
            return

    srv = _QuietHTTP(("127.0.0.1", 0), _MaxVulnHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    home = tmp_path / "max_cli_home"
    home.mkdir()
    orig_home = settings.CYBERT_HOME
    orig_db = settings.DATABASE_URL
    orig_rep = settings.REPORTS_DIR
    orig_internal = settings.ALLOW_INTERNAL_TARGETS
    orig_nuc = settings.NUCLEI_ENABLED
    orig_engine = db_session.engine
    orig_factory = db_session.AsyncSessionFactory
    orig_cli_factory = cli_mod.AsyncSessionFactory
    try:
        settings.CYBERT_HOME = str(home)
        settings.DATABASE_URL = f"sqlite+aiosqlite:///{home}/cybert.db"
        settings.REPORTS_DIR = str(tmp_path / "reports")
        settings.ALLOW_INTERNAL_TARGETS = True
        settings.NUCLEI_ENABLED = False
        new_eng = db_session._make_engine(settings.DATABASE_URL)
        new_fac = db_session.async_sessionmaker(new_eng, class_=AsyncSession, expire_on_commit=False)
        db_session.engine = new_eng
        db_session.AsyncSessionFactory = new_fac
        cli_mod.AsyncSessionFactory = new_fac

        r = await asyncio.to_thread(
            CliRunner().invoke,
            cli_mod.cli,
            [
                "scan",
                f"http://127.0.0.1:{port}",
                "--depth",
                "max",
                "--name",
                "max-e2e",
                "--authorized",
                "--auth-note",
                "Max verification",
                "--allow-internal",
                "--json",
            ],
        )
        assert r.exit_code == 0, r.output
        payload = json.loads(r.stdout)
        assert set(payload["module_results"].keys()) == {"recon", "ports", "dast", "code", "sandbox", "api_test"}
        for m_info in payload["module_results"].values():
            assert m_info["status"] == "completed"
            assert m_info.get("engine")

        cats = {f["category"] for f in payload["findings"]}
        assert "exposed-git" in cats
        assert "exposed-env" in cats
        assert "exposed-debug-page" not in cats
        assert "exposed-api-spec" not in cats
        assert "xss" in cats
        assert "missing-sri" in cats
        assert "secret" in cats
        assert "api-error-handling" in cats
        assert "AKIAIOSFODNN7EXAMPLE" not in r.stdout

        # Inside Docker container, burst > 15 executes all requests and reports threshold cleanly
        rl_target._HITS.clear()
        orig_thresh = rl_target._THRESHOLD
        rl_target._THRESHOLD = 20
        rl_srv = _QuietHTTP(("127.0.0.1", 0), rl_target._TargetHandler)
        rl_port = rl_srv.server_address[1]
        threading.Thread(target=rl_srv.serve_forever, daemon=True).start()
        try:
            settings.CYBERT_CONTAINER = True
            rl_url = f"http://127.0.0.1:{rl_port}"
            scope = ScopeAllowlist(allowed_hosts=["127.0.0.1"], allowed_ips=["127.0.0.1"], allowed_ports={rl_port}, allow_internal=True)
            mod = ApiTestModule()
            rl_findings = [
                f async for f in mod.run_async(
                    rl_url,
                    scope,
                    "active",
                    {
                        "target_url": rl_url,
                        "endpoints": [{"method": "GET", "url": rl_url, "query_params": {}}],
                        "rate_limit_url": rl_url,
                        "rate_limit_burst": 30,
                        "rate_limit_rps": 200,
                    },
                )
            ]
            assert any(f.category == "rate-limit-enforced" and "21/30" in f.title for f in rl_findings)
        finally:
            rl_srv.shutdown()
            rl_target._THRESHOLD = orig_thresh
            rl_target._HITS.clear()
            settings.CYBERT_CONTAINER = False
        await new_eng.dispose()
    finally:
        srv.shutdown()
        settings.CYBERT_HOME = orig_home
        settings.DATABASE_URL = orig_db
        settings.REPORTS_DIR = orig_rep
        settings.ALLOW_INTERNAL_TARGETS = orig_internal
        settings.NUCLEI_ENABLED = orig_nuc
        db_session.engine = orig_engine
        db_session.AsyncSessionFactory = orig_factory
        cli_mod.AsyncSessionFactory = orig_cli_factory


@pytest.mark.asyncio
async def test_docker_auto_activation_strictly_max_only_and_probe_execution(tmp_path, monkeypatch):
    """Docker auto-activation runs ONLY in `max` mode and never in quick/standard/deep."""
    from click.testing import CliRunner
    from app import cli as cli_mod
    from app.core.scope import ScopeAllowlist
    from app.services import docker_orchestrator as d_orch
    from app.services.sandbox_runner import SandboxRunner
    from scripts import docker_max_probe, docker_ratelimit_target as rl_target

    # 1. Policy gates allow Docker ONLY in `max`
    assert d_orch.should_activate_docker("quick") is False
    assert d_orch.should_activate_docker("standard") is False
    assert d_orch.should_activate_docker("deep") is False
    assert d_orch.should_activate_docker("max") is True

    scope_pub = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={443}, allow_internal=False)
    for blocked_depth in ("quick", "standard", "deep"):
        with pytest.raises(ValueError, match="max"):
            await d_orch.execute_docker_max_stage("https://example.com", scope_pub, depth=blocked_depth)
        assert await d_orch.try_execute_max_docker_modules(
            target_url="https://example.com",
            scope=scope_pub,
            depth=blocked_depth,
            planned_modules=["recon", "ports", "dast", "code", "sandbox", "api_test"],
        ) is None

    # Even if SANDBOX_DOCKER_ENABLED=true, SandboxRunner with allow_docker=False (deep mode) must NOT call docker
    called_cmds: List[List[str]] = []

    class _FakeProc:
        def __init__(self, code=0, stdout=b"", stderr=b""):
            self.returncode = code
            self._stdout = stdout
            self._stderr = stderr

        async def communicate(self, input=None):
            return self._stdout, self._stderr

        async def wait(self):
            return self.returncode

        def kill(self):
            pass

    async def _mock_subprocess(*args, **kwargs):
        cmd_list = [str(a) for a in args]
        called_cmds.append(cmd_list)
        if len(cmd_list) >= 2 and cmd_list[1] == "info":
            return _FakeProc(0, b"27.0.0\n")
        if len(cmd_list) >= 3 and cmd_list[1] == "image" and cmd_list[2] == "inspect":
            return _FakeProc(0, d_orch.MAX_PROBE_LABEL_VAL.encode() + b"\n")
        if len(cmd_list) >= 2 and cmd_list[1] == "run":
            out_payload = {
                "docker_active": True,
                "container_name": "cybert-max-testmock",
                "teardown_verified": True,
                "burst_tested": 60,
                "har_json": json.dumps({"log": {"version": "1.2", "entries": []}}),
                "sandbox_findings": [
                    {
                        "module": "sandbox",
                        "source_tool": "docker-sandbox",
                        "title": "Rendered DOM inspected inside Docker",
                        "category": "hidden-iframe",
                        "severity": "medium",
                        "url": "https://example.com/",
                        "cwe_ids": [1021],
                        "confirmed": True,
                    }
                ],
                "api_test_findings": [
                    {
                        "module": "api_test",
                        "source_tool": "rate-limit-check",
                        "title": "Rate limiting enforced (HTTP 429 triggered at request 26/60)",
                        "category": "rate-limit-enforced",
                        "severity": "info",
                        "url": "https://example.com/",
                        "confirmed": True,
                    }
                ],
            }
            return _FakeProc(0, json.dumps(out_payload).encode("utf-8"))
        if len(cmd_list) >= 2 and cmd_list[1] == "rm":
            return _FakeProc(0)
        return _FakeProc(1, b"", b"unexpected cmd")

    monkeypatch.setattr(d_orch.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(d_orch.asyncio, "create_subprocess_exec", _mock_subprocess)

    # Confirm deep --rate-limit-burst > 15 STILL blocked outside Docker
    r_deep_burst = await asyncio.to_thread(
        CliRunner().invoke,
        cli_mod.cli,
        ["scan", "https://example.com", "--depth", "deep", "--rate-limit-burst", "60", "--authorized"],
    )
    assert r_deep_burst.exit_code != 0
    assert "max" in r_deep_burst.output.lower()
    assert called_cmds == []  # zero docker invocations during deep check!

    # Confirm non-max `allow_docker=False` keeps SandboxRunner in-process even if SANDBOX_DOCKER_ENABLED=True
    class _QuietSbxHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")

        def log_message(self, *args):
            return

    sbx_srv = HTTPServer(("127.0.0.1", 0), _QuietSbxHandler)
    sbx_port = sbx_srv.server_address[1]
    threading.Thread(target=sbx_srv.serve_forever, daemon=True).start()
    orig_sbx_env = settings.SANDBOX_DOCKER_ENABLED
    settings.SANDBOX_DOCKER_ENABLED = True
    try:
        sbx = SandboxRunner()
        res_sbx = await sbx.detonate(
            f"http://127.0.0.1:{sbx_port}",
            ScopeAllowlist(allowed_hosts=["127.0.0.1"], allowed_ips=["127.0.0.1"], allowed_ports={sbx_port}, allow_internal=True),
            allow_docker=False,
            timeout_secs=3,
        )
        assert res_sbx.mode == "inprocess"
        assert called_cmds == []
    finally:
        sbx_srv.shutdown()
        settings.SANDBOX_DOCKER_ENABLED = orig_sbx_env

    # 2. Verify `max` mode automatically activates Docker container, verifies flags & teardown
    orig_storage = settings.LOCAL_STORAGE_DIR
    settings.LOCAL_STORAGE_DIR = str(tmp_path / "sbx_storage")
    try:
        res_max = await d_orch.try_execute_max_docker_modules(
            target_url="https://example.com",
            scope=scope_pub,
            depth="max",
            planned_modules=["recon", "ports", "dast", "code", "sandbox", "api_test"],
            rate_limit_burst=60,
        )
        assert res_max is not None
        d_findings, d_meta, handled = res_max
        assert handled == {"sandbox", "api_test"}
        assert d_meta["sandbox"]["status"] == "completed"
        assert "docker-container" in d_meta["sandbox"]["engine"]
        assert d_meta["sandbox"]["teardown_verified"] is True
        assert d_meta["api_test"]["engine"] == "docker-container (burst=60)"
        assert len(d_findings) == 2
        assert any(cmd[1] == "run" and "--read-only" in cmd and "--cap-drop=ALL" in cmd and "-v" not in cmd for cmd in called_cmds)
        assert any(cmd[1] == "rm" and "-f" in cmd for cmd in called_cmds)
    finally:
        settings.LOCAL_STORAGE_DIR = orig_storage

    # 3. Verify `docker_max_probe.py` fail-closed outside container and works end-to-end inside container
    settings.CYBERT_CONTAINER = False
    with pytest.raises(RuntimeError, match="Docker container"):
        await docker_max_probe.run_probe_payload({"target_url": "https://example.com"})

    class _DomAndRateHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/rl":
                rl_target._TargetHandler.do_GET(self)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<html><head><script src='https://cdn.test/lib.js'></script></head>"
                b"<body><iframe width='0' height='0'></iframe></body></html>"
            )

        def log_message(self, *args):
            return

    rl_target._HITS.clear()
    orig_rl = rl_target._THRESHOLD
    rl_target._THRESHOLD = 18
    dom_srv = HTTPServer(("127.0.0.1", 0), _DomAndRateHandler)
    dom_port = dom_srv.server_address[1]
    threading.Thread(target=dom_srv.serve_forever, daemon=True).start()
    try:
        settings.CYBERT_CONTAINER = True
        url_probe = f"http://127.0.0.1:{dom_port}"
        probe_res = await docker_max_probe.run_probe_payload({
            "target_url": url_probe,
            "scope": {
                "allowed_hosts": ["127.0.0.1"],
                "allowed_ips": ["127.0.0.1"],
                "allowed_ports": [dom_port],
                "allow_internal": True,
            },
            "endpoints": [{"method": "GET", "url": url_probe, "query_params": {}}],
            "rate_limit_url": f"{url_probe}/rl",
            "rate_limit_burst": 30,
            "rate_limit_rps": 300,
        })
        assert probe_res["docker_active"] is True
        assert probe_res["burst_tested"] == 30
        assert probe_res["teardown_verified"] is True
        assert any(f["category"] == "hidden-iframe" for f in probe_res["sandbox_findings"])
        assert any(f["category"] == "rate-limit-enforced" and "19/30" in f["title"] for f in probe_res["api_test_findings"])
    finally:
        dom_srv.shutdown()
        rl_target._THRESHOLD = orig_rl
        rl_target._HITS.clear()
        settings.CYBERT_CONTAINER = False
