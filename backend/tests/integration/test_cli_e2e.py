"""
End-to-end CLI tests covering all converted Web UI workflows and production guardrails.
"""
from __future__ import annotations

import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from app import cli as cli_mod
from app.core.config import settings
from app.db import session as db_session


class _VulnCliHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.end_headers()
        self.wfile.write(b"<html><body><form method='post' action='/login'><input name='u'></form></body></html>")

    def log_message(self, *args):
        return


class _QuietTestHTTPServer(HTTPServer):
    def handle_error(self, request, client_address) -> None:
        # Ignore benign ConnectionResetError from nmap TCP probe disconnects.
        return


@pytest.fixture(scope="module")
def cli_server():
    server = _QuietTestHTTPServer(("127.0.0.1", 0), _VulnCliHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()


@pytest.fixture(autouse=True)
def isolated_cli_env(tmp_path):
    """Point settings + SQLAlchemy engine at an isolated temp directory per test."""
    home = tmp_path / "cybert_home"
    home.mkdir(parents=True, exist_ok=True)
    db_path = home / "cybert.db"

    settings.CYBERT_HOME = str(home)
    settings.DATABASE_URL = f"sqlite+aiosqlite:///{db_path}"
    settings.LOCAL_STORAGE_DIR = str(home / "storage")
    settings.REPORTS_DIR = str(tmp_path / "reports")
    settings.ALLOW_INTERNAL_TARGETS = False
    settings.CELERY_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.ZAP_ENABLED = False
    settings.NUCLEI_ENABLED = False

    db_session.engine = db_session._make_engine(settings.DATABASE_URL)
    db_session.AsyncSessionFactory = db_session.async_sessionmaker(
        db_session.engine, class_=db_session.AsyncSession, expire_on_commit=False
    )
    cli_mod.AsyncSessionFactory = db_session.AsyncSessionFactory
    yield tmp_path


def test_cli_doctor():
    runner = CliRunner()
    res = runner.invoke(cli_mod.cli, ["doctor", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["database_ready"] is True
    assert data["secret_key_length"] >= 32


def test_cli_target_verification_scan_findings_retest_export_audit(cli_server, tmp_path):
    url, port = cli_server
    runner = CliRunner()

    # 1. Unverified internal target scan blocked without --authorized and --allow-internal
    r_noauth = runner.invoke(cli_mod.cli, ["scan", url])
    assert r_noauth.exit_code != 0

    r_internal = runner.invoke(cli_mod.cli, ["scan", url, "--authorized"])
    assert r_internal.exit_code != 0

    # 2. Strict verify blocks unverified target (exit 3) without auto-verifying
    r_strict = runner.invoke(cli_mod.cli, ["scan", url, "--authorized", "--allow-internal", "--strict-verify"])
    assert r_strict.exit_code == 3

    # 3. Verify targets list starts unverified & reject signed_auth without crypto envelope
    t_list = json.loads(runner.invoke(cli_mod.cli, ["targets", "list", "--json"]).output)
    assert len(t_list) == 1
    tid = t_list[0]["id"]
    assert t_list[0]["status"] == "unverified"

    r_fake_verify = runner.invoke(cli_mod.cli, ["targets", "verify", tid[:8], "--method", "signed_auth"])
    assert r_fake_verify.exit_code != 0

    # Uploading a raw PDF only archives evidence in pending state (never verifies)
    pdf_file = tmp_path / "evidence.pdf"
    pdf_file.write_bytes(b"%PDF-1.4\n%evidence")
    r_pdf = runner.invoke(cli_mod.cli, ["targets", "auth-doc", tid[:8], str(pdf_file)])
    assert r_pdf.exit_code == 0
    t_pending = json.loads(runner.invoke(cli_mod.cli, ["targets", "show", tid[:8], "--json"]).output)
    assert t_pending["status"] == "pending"
    assert t_pending["crypto_verified"] is False

    # 4. Operator attestation (engagement/call authorization) works cleanly when not strict-verify
    r_scan = runner.invoke(cli_mod.cli, [
        "scan", url, "--depth", "standard", "--name", "cli-prod",
        "--authorized", "--auth-note", "Client verbal approval on call", "--allow-internal", "--json",
    ])
    assert r_scan.exit_code == 0, r_scan.output
    scan_data = json.loads(r_scan.output)
    scan_id = scan_data["scan_id"]
    assert scan_data["finding_count"] >= 1
    assert Path(scan_data["reports"]["html_path"]).exists()
    assert Path(scan_data["reports"]["pdf_path"]).exists()
    assert Path(scan_data["reports"]["sarif_path"]).exists()

    t_after = json.loads(runner.invoke(cli_mod.cli, ["targets", "show", tid[:8], "--json"]).output)
    assert t_after["status"] == "verified"
    assert t_after["verification_method"] == "operator_attestation"

    # Real Ed25519 cryptographic signed authorization verifies with crypto_verified=True
    r_gen = runner.invoke(cli_mod.cli, ["signers", "generate", "cli-signer-1", "Test CA"])
    assert r_gen.exit_code == 0, r_gen.output
    priv_key = Path(settings.CYBERT_HOME) / "signer-keys" / "cli-signer-1.key"
    cauth_file = tmp_path / "signed_auth.cauth"
    r_sign = runner.invoke(cli_mod.cli, [
        "signers", "sign-auth", "cli-signer-1", str(priv_key), "127.0.0.1",
        "--target-id", tid, "--out", str(cauth_file),
    ])
    assert r_sign.exit_code == 0, r_sign.output
    r_auth = runner.invoke(cli_mod.cli, ["targets", "auth-doc", tid[:8], str(cauth_file)])
    assert r_auth.exit_code == 0, r_auth.output
    t_crypto = json.loads(runner.invoke(cli_mod.cli, ["targets", "show", tid[:8], "--json"]).output)
    assert t_crypto["crypto_verified"] is True
    assert t_crypto["verification_method"] == "signed_auth"

    # 5. Scans show, export, retest, diff
    r_show = runner.invoke(cli_mod.cli, ["scans", "show", scan_id[:8]])
    assert r_show.exit_code == 0
    assert "Severity Distribution" in r_show.output

    sarif_out = tmp_path / "out.sarif"
    r_exp = runner.invoke(cli_mod.cli, ["scans", "export", scan_id[:8], "--format", "sarif", "--out", str(sarif_out)])
    assert r_exp.exit_code == 0
    assert json.loads(sarif_out.read_text())["version"] == "2.1.0"

    r_retest = runner.invoke(cli_mod.cli, ["scans", "retest", scan_id[:8], "--allow-internal", "--json"])
    assert r_retest.exit_code == 0, r_retest.output
    retest_id = json.loads(r_retest.output)["scan_id"]

    r_diff = runner.invoke(cli_mod.cli, ["scans", "diff", retest_id[:8], "--json"])
    assert r_diff.exit_code == 0

    # 6. Findings inspect & false_positive + audit log
    fid = scan_data["findings"][0]["id"]
    r_fshow = runner.invoke(cli_mod.cli, ["findings", "show", fid[:8]])
    assert r_fshow.exit_code == 0
    r_fp = runner.invoke(cli_mod.cli, ["findings", "status", fid[:8], "false_positive", "--reason", "Dev banner"])
    assert r_fp.exit_code == 0

    r_audit = runner.invoke(cli_mod.cli, ["audit", "--json"])
    assert r_audit.exit_code == 0
    actions = {item["action"] for item in json.loads(r_audit.output)}
    assert "target.verified_signed_auth" in actions
    assert "finding.status_changed" in actions


def test_cli_code_scan_api_test_and_schedules(cli_server, tmp_path):
    url, port = cli_server
    runner = CliRunner()

    # Code scan dir & zip & git SSRF block
    src_dir = tmp_path / "sample_src"
    src_dir.mkdir()
    (src_dir / "app.py").write_text("AWS_SECRET = 'AKIAIOSFODNN7EXAMPLE'\neval(input())\n")
    (src_dir / "requirements.txt").write_text("pyyaml==5.3.1\n")

    r_dir = runner.invoke(cli_mod.cli, ["code-scan", "dir", str(src_dir), "--fail-on", "critical", "--json"])
    assert r_dir.exit_code in (0, 2)
    dir_data = json.loads(r_dir.output)
    assert dir_data["finding_count"] >= 3

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../escape.txt", "bad")
    assert runner.invoke(cli_mod.cli, ["code-scan", "zip", str(evil_zip)]).exit_code != 0

    # Git SSRF blocked
    assert runner.invoke(cli_mod.cli, ["code-scan", "git", "http://127.0.0.1:8000/repo.git"]).exit_code != 0
    assert runner.invoke(cli_mod.cli, ["code-scan", "git", "http://169.254.169.254/repo.git"]).exit_code != 0

    # API test import & repeat SSRF block
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": url}],
        "paths": {"/items": {"get": {}}},
    }))
    r_imp = runner.invoke(cli_mod.cli, ["api-test", "import", str(spec), "--json"])
    assert r_imp.exit_code == 0
    assert len(json.loads(r_imp.output)) == 1

    assert runner.invoke(cli_mod.cli, ["api-test", "repeat", "GET", "http://169.254.169.254/latest/"]).exit_code != 0
    assert runner.invoke(cli_mod.cli, ["api-test", "repeat", "GET", f"{url}/items"]).exit_code != 0

    # Verified internal target + schedules lifecycle + Docker-only hammering guardrail
    t_res = json.loads(runner.invoke(cli_mod.cli, [
        "targets", "add", "Local", "127.0.0.1", "--ports", f"80,443,{port}", "--allow-internal", "--json",
    ]).output)
    tid = t_res["id"]

    # Arbitrary plain bytes rejected cleanly (not even valid PDF magic bytes)
    bad_file = tmp_path / "fake.pdf"
    bad_file.write_bytes(b"auth-doc")
    assert runner.invoke(cli_mod.cli, ["targets", "auth-doc", tid[:8], str(bad_file)]).exit_code != 0

    # Operator attestation OR cryptographic signed auth verifies target cleanly
    assert runner.invoke(cli_mod.cli, ["targets", "authorize", tid[:8], "--note", "Local integration test"]).exit_code == 0

    # High-burst rate-limit stress outside Docker blocked cleanly
    r_burst = runner.invoke(cli_mod.cli, [
        "api-test", "run", tid[:8], url, "--rate-limit-url", url, "--rate-limit-burst", "50",
        "--authorized", "--allow-internal",
    ])
    assert r_burst.exit_code != 0
    assert "Docker" in r_burst.output

    # Verified repeat succeeds
    r_rep = runner.invoke(cli_mod.cli, ["api-test", "repeat", "GET", f"{url}/items", "--target-id", tid[:8], "--allow-internal", "--json"])
    assert r_rep.exit_code == 0
    assert json.loads(r_rep.output)["status_code"] == 200

    # Schedules CRUD
    assert runner.invoke(cli_mod.cli, ["schedules", "add", "EveryMin", tid[:8], "* * * * *"]).exit_code == 0
    scheds = json.loads(runner.invoke(cli_mod.cli, ["schedules", "list", "--json"]).output)
    assert len(scheds) == 1
    sid = scheds[0]["id"]
    assert runner.invoke(cli_mod.cli, ["schedules", "pause", sid[:8]]).exit_code == 0
    assert runner.invoke(cli_mod.cli, ["schedules", "resume", sid[:8]]).exit_code == 0
    assert runner.invoke(cli_mod.cli, ["schedules", "delete", sid[:8]]).exit_code == 0
