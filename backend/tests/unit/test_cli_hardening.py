"""
Hardening unit & edge-case tests for CLI validators, interactive prompts,
output ANSI sanitization, and error handling.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from app import cli as cli_mod
from app.core.config import settings
from app.core.validators import (
    ValidationError,
    sanitize_terminal_text,
    validate_cron,
    validate_domain,
    validate_non_empty,
    validate_ports,
    validate_report_name,
    validate_url,
)
from app.db import session as db_session


class _AnsiInjectionServer(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        # Attempt terminal escape injection via Server banner
        self.send_header("Server", "\x1b[31mFAKE-RED\x1b[0m\x1b]2;PWNED\x07Apache/2.4.49")
        self.end_headers()
        self.wfile.write(b"<html><body>Hello</body></html>")

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def ansi_server():
    srv = HTTPServer(("127.0.0.1", 0), _AnsiInjectionServer)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def isolated_env(tmp_path):
    home = tmp_path / "cybert_home"
    home.mkdir(parents=True, exist_ok=True)
    db_path = home / "cybert.db"
    settings.CYBERT_HOME = str(home)
    settings.DATABASE_URL = f"sqlite+aiosqlite:///{db_path}"
    settings.LOCAL_STORAGE_DIR = str(home / "storage")
    settings.REPORTS_DIR = str(tmp_path / "reports")
    settings.ALLOW_INTERNAL_TARGETS = False
    settings.STRICT_VERIFY = False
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


# ── Validator unit edge cases ─────────────────────────────────────────────────

@pytest.mark.parametrize("bad_url", [
    "",
    "   ",
    None,
    "example.com",
    "ftp://example.com",
    "javascript:alert(1)",
    "http://",
    "https://user:pass@example.com/path",
    "https://example.com:99999/",
    "https://example.com/with space",
    "-upload-pack",
    "https://example.com/\x00null",
    "https://example.com/\r\nInjected: 1",
])
def test_validate_url_rejects_invalid(bad_url):
    with pytest.raises(ValidationError):
        validate_url(bad_url)


@pytest.mark.parametrize("good_url", [
    "https://example.com",
    "http://localhost:8080/login?a=1",
    "https://sub.domain.co.uk:8443/api",
])
def test_validate_url_accepts_valid(good_url):
    assert validate_url(good_url) == good_url


@pytest.mark.parametrize("bad_name", [
    "",
    "   ",
    None,
    ".",
    "..",
    "../escape",
    "foo/bar",
    "foo\\bar",
    "---",
    "!!!",
    "x\x00y",
])
def test_validate_report_name_blocks_null_and_traversal(bad_name):
    with pytest.raises(ValidationError):
        validate_report_name(bad_name)


@pytest.mark.parametrize("bad_ports", [
    "",
    "   ",
    "0",
    "65536",
    "-1",
    "80,abc",
    "80,,443",
])
def test_validate_ports_rejects_invalid(bad_ports):
    with pytest.raises(ValidationError):
        validate_ports(bad_ports)


@pytest.mark.parametrize("bad_cron", [
    "",
    "   ",
    "* * *",
    "a b c d e",
    "60 * * * *",
    "* 25 * * *",
    "* * 0 * *",
    "* * * 13 *",
    "* * * * 9",
    "*/0 * * * *",
    "5-2 * * * *",
    "1,,2 * * * *",
])
def test_validate_cron_rejects_out_of_bounds(bad_cron):
    with pytest.raises(ValidationError):
        validate_cron(bad_cron)


def test_validate_cron_accepts_valid():
    assert validate_cron("*/15 2 * * 1-5") == "*/15 2 * * 1-5"


def test_validate_domain_and_non_empty():
    assert validate_domain("Sub.Example.COM.") == "sub.example.com"
    assert validate_domain("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValidationError):
        validate_domain("bad host/path")
    with pytest.raises(ValidationError):
        validate_non_empty("   ", "field")
    with pytest.raises(ValidationError):
        validate_non_empty("hi\x1b[31m", "field")


def test_sanitize_terminal_text_strips_ansi_and_control():
    dirty = "\x1b[31mRED\x1b[0m\x1b]0;TITLE\x07\r\nNext\tLine\x00"
    clean = sanitize_terminal_text(dirty)
    assert "\x1b" not in clean
    assert "\x00" not in clean
    assert "\r" not in clean
    assert "RED" in clean


# ── CLI edge-case & interactive validation tests ──────────────────────────────

def test_cli_rejects_edge_case_bad_flags(tmp_path):
    runner = CliRunner()
    # Bad report folder names
    for bad_name in ["   ", "../etc", "foo/bar", "---"]:
        r = runner.invoke(cli_mod.cli, ["scan", "https://example.com", "--name", bad_name, "--authorized"])
        assert r.exit_code != 0

    # Whitespace-only --auth-note rejected
    r_note = runner.invoke(cli_mod.cli, [
        "scan", "https://example.com", "--name", "ok", "--authorized", "--auth-note", "   ",
    ])
    assert r_note.exit_code != 0

    # Bad ports / domain on targets add
    assert runner.invoke(cli_mod.cli, ["targets", "add", "App", "bad/domain"]).exit_code != 0
    assert runner.invoke(cli_mod.cli, ["targets", "add", "App", "example.com", "--ports", "99999"]).exit_code != 0
    assert runner.invoke(cli_mod.cli, ["targets", "add", "   ", "example.com"]).exit_code != 0

    # Bad header / method on api-test repeat
    assert runner.invoke(cli_mod.cli, ["api-test", "repeat", "NOPE", "https://example.com"]).exit_code != 0
    assert runner.invoke(cli_mod.cli, ["api-test", "repeat", "GET", "https://example.com", "-H", "BadHeader"]).exit_code != 0

    # Empty zip archive rejected
    empty_zip = tmp_path / "empty.zip"
    empty_zip.write_bytes(b"")
    assert runner.invoke(cli_mod.cli, ["code-scan", "zip", str(empty_zip)]).exit_code != 0


def test_interactive_hub_reprompts_on_null_and_invalid_values():
    """
    Feed invalid/blank values first at every prompt, verify CyberT rejects them
    and loops until valid input (or exits cleanly on 0).
    """
    runner = CliRunner()
    # Menu: invalid '99', blank '   ', then '9' (doctor), then '1' (quick scan),
    # blank URL '', bad URL 'not-a-url', then valid URL 'http://127.0.0.1:9',
    # bad depth 'ultra', valid 'quick', traversal folder '../bad', valid 'ok',
    # decline auth 'n' -> handles ClickException gracefully, then '0' (Exit).
    inputs = "\n".join([
        "99",
        "   ",
        "9",
        "1",
        "   ",
        "not-a-url",
        "ftp://example.com",
        "http://127.0.0.1:9",
        "ultra",
        "quick",
        "../bad",
        "   ",
        "ok-report",
        "n",
        "0",
    ]) + "\n"
    res = runner.invoke(cli_mod.cli, [], input=inputs)
    assert res.exit_code == 0, res.output
    assert "Every Website Has Secrets. We're Here for the Tea." in res.output
    assert "Invalid choice" in res.output or "cannot be empty" in res.output
    assert "Invalid input" in res.output
    assert "Goodbye." in res.output


def test_ansi_injection_stripped_from_cli_scan_output(ansi_server):
    runner = CliRunner()
    res = runner.invoke(cli_mod.cli, [
        "scan", ansi_server, "--depth", "standard", "--name", "ansi-check",
        "--authorized", "--allow-internal",
    ])
    assert res.exit_code == 0, res.output
    # Ensure OSC title-hijack sequence (\x1b]2;PWNED\x07) was stripped before terminal output
    assert "PWNED\x07" not in res.output
    assert "\x1b]2;" not in res.output
    assert "Every Website Has Secrets. We're Here for the Tea." in res.output
