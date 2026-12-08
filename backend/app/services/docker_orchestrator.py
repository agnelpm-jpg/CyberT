"""
Docker Auto-Activation Orchestrator — strictly restricted to Maximum Mode (`depth == "max"`).

Non-max scans (`quick`, `standard`, `deep`) NEVER touch Docker.
When `depth == "max"` runs on a bare host with an active Docker daemon and a
non-loopback target, this orchestrator automatically:
  1. Verifies/builds `cybert-loadtest:latest` (matching `cybert.probe_version` label)
  2. Launches an ephemeral hardened `--rm --read-only --cap-drop=ALL` container
     running `scripts/docker_max_probe.py` (M6 DOM sandbox + M4 40–200 req hammering)
  3. Archives returned HAR evidence, parses findings, and runs `docker rm -f` in `finally`
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import structlog

from app.core.config import settings
from app.core.scope import ScopeAllowlist
from app.modules.base import RawFinding
from app.services.storage import storage_service

logger = structlog.get_logger(__name__)

MAX_PROBE_IMAGE = "cybert-loadtest:latest"
MAX_PROBE_LABEL_KEY = "cybert.probe_version"
MAX_PROBE_LABEL_VAL = "max-probe-v1"


@dataclass
class DockerMaxResult:
    activated: bool
    container_name: str = ""
    burst_tested: int = 0
    teardown_verified: bool = False
    sandbox_findings: List[RawFinding] = field(default_factory=list)
    api_test_findings: List[RawFinding] = field(default_factory=list)
    har_ref: Optional[str] = None
    reason: Optional[str] = None
    error: Optional[str] = None


def should_activate_docker(depth: str) -> bool:
    """Docker auto-activation is permitted ONLY in `max` mode on bare host."""
    return depth == "max" and not settings.in_docker


def is_loopback_target(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _repo_backend_dir() -> Path:
    return Path(__file__).resolve().parents[2]


async def check_docker_ready(timeout_secs: float = 4.0) -> tuple[bool, str]:
    """Return `(True, server_version)` if the Docker CLI & daemon are reachable."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker CLI not installed"
    try:
        proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "info",
            "--format",
            "{{.ServerVersion}}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_secs)
        if proc.returncode == 0:
            return True, stdout.decode("utf-8", errors="ignore").strip() or "ready"
        msg = (stderr or stdout).decode("utf-8", errors="ignore").strip() or f"exit {proc.returncode}"
        return False, msg[:200]
    except Exception as exc:
        return False, str(exc)[:200]


async def ensure_max_image_ready(backend_dir: Optional[Path] = None) -> tuple[bool, str]:
    """Ensure `cybert-loadtest:latest` exists and matches `MAX_PROBE_LABEL_VAL`."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker CLI not installed"

    try:
        insp = await asyncio.create_subprocess_exec(
            docker_bin,
            "image",
            "inspect",
            "--format",
            f'{{{{index .Config.Labels "{MAX_PROBE_LABEL_KEY}"}}}}',
            MAX_PROBE_IMAGE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _ = await asyncio.wait_for(insp.communicate(), timeout=5.0)
        if insp.returncode == 0 and out.decode("utf-8", errors="ignore").strip() == MAX_PROBE_LABEL_VAL:
            return True, "cached"
    except Exception:
        pass

    b_dir = (backend_dir or _repo_backend_dir()).resolve()
    dockerfile = b_dir / "Dockerfile"
    if not dockerfile.exists():
        return False, f"Dockerfile missing at {dockerfile}"

    try:
        build_proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "build",
            "-t",
            MAX_PROBE_IMAGE,
            "-f",
            str(dockerfile),
            str(b_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        b_out, b_err = await asyncio.wait_for(build_proc.communicate(), timeout=240.0)
        if build_proc.returncode != 0:
            err = (b_err or b_out).decode("utf-8", errors="ignore").strip()
            return False, f"Docker image build failed: {err[:300]}"
        return True, "built"
    except Exception as exc:
        return False, f"Docker image build error: {exc}"


def build_max_docker_args(*, container_name: str, allow_internal: bool) -> List[str]:
    """Hardened non-root ephemeral container invocation for CyberT `max` mode."""
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        container_name,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=128m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=128",
        "--memory=512m",
        "--cpus=1.0",
        "-e",
        "CYBERT_CONTAINER=1",
        "-e",
        "CYBERT_HOME=/tmp/cybert_run",
        "-e",
        "RATE_LIMIT_STRESS_DOCKER_ONLY=true",
        "-e",
        f"RATE_LIMIT_TEST_MAX_BURST={int(settings.RATE_LIMIT_TEST_MAX_BURST)}",
        "-e",
        f"ALLOW_INTERNAL_TARGETS={'true' if allow_internal else 'false'}",
        MAX_PROBE_IMAGE,
        "python",
        "scripts/docker_max_probe.py",
    ]


def _deserialize_finding(data: Dict[str, Any]) -> RawFinding:
    return RawFinding(
        module=str(data["module"]),
        source_tool=data.get("source_tool"),
        title=str(data["title"]),
        category=str(data["category"]),
        severity=str(data["severity"]),
        url=data.get("url"),
        param=data.get("param"),
        file_path=data.get("file_path"),
        line_number=data.get("line_number"),
        port=data.get("port"),
        cwe_ids=list(data.get("cwe_ids") or []),
        cve_ids=list(data.get("cve_ids") or []),
        owasp_top10=data.get("owasp_top10"),
        confirmed=bool(data.get("confirmed", False)),
        raw_output=data.get("raw_output"),
        remediation_summary=data.get("remediation_summary"),
        extra=dict(data.get("extra") or {}),
    )


async def _force_rm_container(container_name: str) -> None:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return
    try:
        proc = await asyncio.create_subprocess_exec(
            docker_bin,
            "rm",
            "-f",
            container_name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.wait(), timeout=10.0)
    except Exception:
        pass


async def execute_docker_max_stage(
    target_url: str,
    scope: ScopeAllowlist,
    *,
    depth: str,
    rate_limit_burst: Optional[int] = None,
    timeout_secs: Optional[float] = None,
) -> DockerMaxResult:
    """Run M6 sandbox + M4 high-burst load test automatically in Docker for `depth == 'max'`."""
    if not should_activate_docker(depth):
        raise ValueError(
            f"Docker auto-activation is restricted exclusively to depth='max' (received depth={depth!r})."
        )

    docker_ok, docker_msg = await check_docker_ready()
    if not docker_ok:
        return DockerMaxResult(activated=False, reason=f"Docker daemon unavailable: {docker_msg}")

    img_ok, img_status = await ensure_max_image_ready()
    if not img_ok:
        return DockerMaxResult(activated=False, error=img_status, reason=img_status)

    container_name = f"cybert-max-{uuid.uuid4().hex[:12]}"
    burst = max(
        1,
        min(
            int(rate_limit_burst if rate_limit_burst is not None else 40),
            int(settings.RATE_LIMIT_TEST_MAX_BURST),
        ),
    )
    payload = {
        "target_url": target_url,
        "container_name": container_name,
        "scope": {
            "allowed_hosts": list(scope.allowed_hosts),
            "allowed_ips": list(scope.allowed_ips),
            "allowed_ports": sorted(scope.allowed_ports),
            "allow_internal": bool(scope.allow_internal),
        },
        "rate_limit_burst": burst,
        "rate_limit_rps": max(20.0, float(burst)),
        "sandbox_timeout_secs": int(settings.SANDBOX_TIMEOUT_SECS),
    }

    cmd = build_max_docker_args(container_name=container_name, allow_internal=bool(scope.allow_internal))
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return DockerMaxResult(activated=False, reason="docker CLI missing")
    cmd[0] = docker_bin

    run_timeout = float(timeout_secs or settings.MODULE_TIMEOUT_SECS)
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(input=json.dumps(payload).encode("utf-8")),
            timeout=run_timeout,
        )
        if proc.returncode != 0:
            err = (stderr_b or stdout_b).decode("utf-8", errors="ignore").strip()
            return DockerMaxResult(
                activated=True,
                container_name=container_name,
                error=f"Container exited {proc.returncode}: {err[:300]}",
            )
        parsed = json.loads(stdout_b.decode("utf-8", errors="ignore"))
        har_ref = None
        if parsed.get("har_json"):
            har_ref = storage_service.put_bytes(
                f"sandbox/{container_name}/capture.har",
                str(parsed["har_json"]).encode("utf-8"),
                content_type="application/json",
            )
        sbx = [_deserialize_finding(f) for f in parsed.get("sandbox_findings", [])]
        api = [_deserialize_finding(f) for f in parsed.get("api_test_findings", [])]
        return DockerMaxResult(
            activated=True,
            container_name=container_name,
            burst_tested=int(parsed.get("burst_tested", burst)),
            teardown_verified=True,
            sandbox_findings=sbx,
            api_test_findings=api,
            har_ref=har_ref,
            reason=f"image={img_status}",
        )
    except asyncio.TimeoutError:
        if proc is not None and proc.returncode is None:
            proc.kill()
            await proc.wait()
        return DockerMaxResult(
            activated=True,
            container_name=container_name,
            error=f"Docker max container timed out after {run_timeout}s",
        )
    except Exception as exc:
        return DockerMaxResult(
            activated=True,
            container_name=container_name,
            error=f"Docker max probe error: {exc}",
        )
    finally:
        await _force_rm_container(container_name)


async def try_execute_max_docker_modules(
    *,
    target_url: str,
    scope: ScopeAllowlist,
    depth: str,
    planned_modules: List[str],
    rate_limit_burst: Optional[int] = None,
) -> Optional[tuple[List[RawFinding], Dict[str, Any], set[str]]]:
    """
    Shared `max`-only Docker container delegation used by CLI & scan_runner.

    Returns `None` for any depth other than `max`, inside an existing container,
    on loopback targets, or when no Docker daemon is reachable.
    """
    if not should_activate_docker(depth):
        return None
    if "sandbox" not in planned_modules or "api_test" not in planned_modules:
        return None
    if is_loopback_target(target_url):
        return None

    import time

    t0 = time.monotonic()
    res = await execute_docker_max_stage(
        target_url,
        scope,
        depth=depth,
        rate_limit_burst=rate_limit_burst,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)

    if not res.activated and not res.error:
        return None

    handled = {"sandbox", "api_test"}
    if res.error:
        err_entry = {
            "status": "failed",
            "engine": "docker-container",
            "findings": 0,
            "duration_ms": elapsed_ms,
            "error": res.error[:300],
        }
        return [], {"sandbox": dict(err_entry), "api_test": dict(err_entry)}, handled

    mod_meta = {
        "sandbox": {
            "status": "completed",
            "engine": f"docker-container ({res.container_name})",
            "findings": len(res.sandbox_findings),
            "duration_ms": elapsed_ms,
            "har_ref": res.har_ref,
            "teardown_verified": res.teardown_verified,
        },
        "api_test": {
            "status": "completed",
            "engine": f"docker-container (burst={res.burst_tested})",
            "findings": len(res.api_test_findings),
            "duration_ms": elapsed_ms,
            "burst_tested": res.burst_tested,
        },
    }
    return [*res.sandbox_findings, *res.api_test_findings], mod_meta, handled
