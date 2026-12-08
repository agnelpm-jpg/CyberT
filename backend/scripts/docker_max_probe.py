"""
Container-side runner for CyberT Maximum Mode (`--depth max`).

Invoked ephemerally via hardened `docker run --rm ... cybert-loadtest:latest
python scripts/docker_max_probe.py` with JSON config supplied on stdin.

Executes M6 sandbox DOM/redirect/script inspection and M4 API fuzz + high-burst
rate-limit stress testing strictly inside the isolated container environment
(`CYBERT_CONTAINER=1`), emitting pure JSON results on stdout.
"""
from __future__ import annotations

import asyncio
import json
import logging
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List

import structlog

# Ensure logs go to stderr so stdout carries only machine-readable JSON.
logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
    logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
)

_APP_ROOT = Path(__file__).resolve().parents[1]
if str(_APP_ROOT) not in sys.path:
    sys.path.insert(0, str(_APP_ROOT))

from app.core.config import settings
from app.core.scope import ScopeAllowlist, enforce_scope
from app.modules.api_test import ApiTestModule
from app.modules.base import RawFinding
from app.modules.sandbox import SandboxModule
from app.services.sandbox_runner import SandboxRunner


def _serialize_finding(raw: RawFinding) -> Dict[str, Any]:
    return {
        "module": raw.module,
        "source_tool": raw.source_tool,
        "title": raw.title,
        "category": raw.category,
        "severity": raw.severity,
        "url": raw.url,
        "param": raw.param,
        "file_path": raw.file_path,
        "line_number": raw.line_number,
        "port": raw.port,
        "cwe_ids": list(raw.cwe_ids or []),
        "cve_ids": list(raw.cve_ids or []),
        "owasp_top10": raw.owasp_top10,
        "confirmed": bool(raw.confirmed),
        "raw_output": raw.raw_output,
        "remediation_summary": raw.remediation_summary,
        "extra": dict(raw.extra or {}),
    }


async def run_probe_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    if not settings.in_docker:
        raise RuntimeError("docker_max_probe must execute inside a Docker container (CYBERT_CONTAINER=1).")

    target_url = str(payload["target_url"])
    scope_dict = payload.get("scope") or {}
    scope = ScopeAllowlist(
        allowed_hosts=list(scope_dict.get("allowed_hosts") or []),
        allowed_ips=list(scope_dict.get("allowed_ips") or []),
        allowed_ports={int(p) for p in (scope_dict.get("allowed_ports") or [80, 443])},
        allow_internal=bool(scope_dict.get("allow_internal", False)),
    )
    enforce_scope(target_url, scope)

    timeout_secs = int(payload.get("sandbox_timeout_secs") or 25)
    burst = max(1, min(int(payload.get("rate_limit_burst") or 40), int(settings.RATE_LIMIT_TEST_MAX_BURST)))
    rps = float(payload.get("rate_limit_rps") or max(20.0, float(burst)))
    container_id = str(payload.get("container_name") or socket.gethostname())

    # 1. M6 Isolated Sandbox Detonation inside this ephemeral container
    runner = SandboxRunner()
    det = await runner._run_inprocess_fallback(target_url, scope, container_id, timeout_secs)
    sandbox_raw = SandboxModule.analyze_detonation(det)
    for item in sandbox_raw:
        item.source_tool = "docker-sandbox"

    # 2. M4 Active API Fuzz + High-Burst Rate-Limit Hammering inside container
    api_mod = ApiTestModule()
    api_cfg: Dict[str, Any] = {
        "target_url": target_url,
        "endpoints": list(payload.get("endpoints") or []),
        "rate_limit_url": payload.get("rate_limit_url") or target_url,
        "rate_limit_burst": burst,
        "rate_limit_rps": rps,
    }
    api_raw = [f async for f in api_mod.run_async(target_url, scope, "active", api_cfg)]

    return {
        "docker_active": True,
        "container_name": container_id,
        "teardown_verified": bool(det.teardown_verified),
        "burst_tested": burst,
        "har_json": det.har_json,
        "sandbox_findings": [_serialize_finding(f) for f in sandbox_raw],
        "api_test_findings": [_serialize_finding(f) for f in api_raw],
    }


def main() -> None:
    raw_input = sys.stdin.read()
    payload = json.loads(raw_input)
    result = asyncio.run(run_probe_payload(payload))
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
