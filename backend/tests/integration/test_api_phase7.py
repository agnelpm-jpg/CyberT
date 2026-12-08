"""
Phase 7 integration tests — Hard timeout enforcement, verified teardown,
and DOM/HAR inspection against a local server.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.core.config import settings
from app.core.scope import ScopeAllowlist
from app.modules.sandbox import SandboxModule
from app.services.sandbox_runner import SandboxRunner


class _SandboxHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(3.0)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<html><head><script src='https://cdn.thirdparty.test/lib.js'></script></head>"
            b"<body><iframe src='/ad' width='0' height='0'></iframe>"
            b"<script>eval(atob('eA=='))</script></body></html>"
        )

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def local_sandbox_server():
    server = HTTPServer(("127.0.0.1", 0), _SandboxHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()


@pytest.mark.asyncio
async def test_sandbox_detonation_and_teardown_verified(local_sandbox_server, tmp_path):
    settings.SANDBOX_DOCKER_ENABLED = False
    settings.MINIO_ENABLED = False
    settings.LOCAL_STORAGE_DIR = str(tmp_path / "storage")

    url, port = local_sandbox_server
    scope = ScopeAllowlist(allowed_hosts=["127.0.0.1"], allowed_ports={port}, allow_internal=True)

    runner = SandboxRunner()
    res = await runner.detonate(url, scope, timeout_secs=5)
    assert res.teardown_verified is True
    assert runner.last_teardown_verified is True
    assert res.har_bytes > 0

    mod = SandboxModule()
    findings = [f async for f in mod.run_async(url, scope, "passive", {"sandbox_timeout_secs": 5})]
    cats = {f.category for f in findings}
    assert "hidden-iframe" in cats
    assert "obfuscated-js" in cats
    assert "third-party-scripts" in cats


@pytest.mark.asyncio
async def test_sandbox_hard_timeout_triggers_verified_teardown(local_sandbox_server):
    settings.SANDBOX_DOCKER_ENABLED = False
    url, port = local_sandbox_server
    scope = ScopeAllowlist(allowed_hosts=["127.0.0.1"], allowed_ports={port}, allow_internal=True)

    runner = SandboxRunner()
    res = await runner.detonate(f"{url}/slow", scope, timeout_secs=1)
    assert res.timed_out is True
    assert res.teardown_verified is True
    assert runner.last_teardown_verified is True
