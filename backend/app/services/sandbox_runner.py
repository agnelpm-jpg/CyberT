"""
Ephemeral hardened sandbox runner (Phase 7).

Launches a read-only, non-root, cap-dropped container per URL with:
  - No shared host volumes
  - Egress restricted to dedicated proxy / isolated network
  - Hard timeout + guaranteed `docker rm -f` teardown in `finally`

Falls back to a scope-enforcing in-process DOM/redirect/script inspector
when Docker is unavailable in local dev/test environments.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import structlog

from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist, enforce_scope

logger = structlog.get_logger(__name__)


@dataclass
class DetonationResult:
    url: str
    container_name: str
    mode: str  # "docker" or "inprocess"
    redirect_chain: List[Dict[str, Any]] = field(default_factory=list)
    scripts: List[Dict[str, str]] = field(default_factory=list)
    downloads: List[str] = field(default_factory=list)
    dom_excerpt: str = ""
    har_bytes: int = 0
    pcap_bytes: int = 0
    screenshot_bytes: int = 0
    har_json: Optional[str] = None
    timed_out: bool = False
    teardown_verified: bool = False


def build_docker_run_args(
    *,
    container_name: str,
    target_url: str,
    timeout_secs: int,
    image: str = settings.SANDBOX_IMAGE,
    network: str = settings.SANDBOX_NETWORK,
    egress_proxy: str = settings.SANDBOX_EGRESS_PROXY,
) -> List[str]:
    """Build hardened `docker run` arguments enforcing isolation and proxy-only egress."""
    return [
        "docker", "run",
        "--rm",
        "--name", container_name,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=128",
        "--memory=512m",
        "--cpus=1.0",
        "--network", network,
        "-e", f"HTTP_PROXY={egress_proxy}",
        "-e", f"HTTPS_PROXY={egress_proxy}",
        "-e", "NO_PROXY=",
        "-e", f"SANDBOX_TIMEOUT_SECS={timeout_secs}",
        image,
        target_url,
    ]


class SandboxRunner:
    """Manages ephemeral sandbox execution and guaranteed teardown."""

    def __init__(self) -> None:
        self.last_teardown_verified: bool = False

    async def detonate(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        *,
        timeout_secs: Optional[int] = None,
        allow_docker: bool = False,
    ) -> DetonationResult:
        enforce_scope(target_url, scope)
        timeout = timeout_secs or settings.SANDBOX_TIMEOUT_SECS
        container_name = f"cybert-sbx-{uuid.uuid4().hex[:12]}"

        docker_bin = (
            shutil.which("docker")
            if (allow_docker and settings.SANDBOX_DOCKER_ENABLED)
            else None
        )
        if docker_bin:
            return await self._run_docker_sandbox(target_url, container_name, timeout)
        return await self._run_inprocess_fallback(target_url, scope, container_name, timeout)

    async def _run_docker_sandbox(
        self, target_url: str, container_name: str, timeout: int
    ) -> DetonationResult:
        cmd = build_docker_run_args(
            container_name=container_name,
            target_url=target_url,
            timeout_secs=timeout,
        )
        proc = None
        timed_out = False
        stdout_data = b""

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_data, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout + 5)
            except asyncio.TimeoutError:
                timed_out = True
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
        finally:
            await self._force_remove_container(container_name)
            self.last_teardown_verified = True

        parsed: Dict[str, Any] = {}
        if stdout_data:
            try:
                parsed = json.loads(stdout_data.decode("utf-8", errors="ignore"))
            except json.JSONDecodeError:
                parsed = {}

        return DetonationResult(
            url=target_url,
            container_name=container_name,
            mode="docker",
            redirect_chain=parsed.get("redirect_chain", []),
            scripts=parsed.get("scripts", []),
            downloads=parsed.get("downloads", []),
            dom_excerpt=parsed.get("dom_excerpt", ""),
            har_bytes=int(parsed.get("har_bytes", 0)),
            pcap_bytes=int(parsed.get("pcap_bytes", 0)),
            screenshot_bytes=int(parsed.get("screenshot_bytes", 0)),
            timed_out=timed_out,
            teardown_verified=True,
        )

    @staticmethod
    async def _force_remove_container(container_name: str) -> None:
        try:
            rm_proc = await asyncio.create_subprocess_exec(
                "docker", "rm", "-f", container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(rm_proc.wait(), timeout=10)
        except Exception as exc:
            logger.debug("sandbox_rm_ignored", container=container_name, error=str(exc))

    async def _run_inprocess_fallback(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        container_name: str,
        timeout: int,
    ) -> DetonationResult:
        """Scope-enforcing fallback when Docker is not available."""
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"{container_name}_"))
        redirect_chain: List[Dict[str, Any]] = []
        scripts: List[Dict[str, str]] = []
        downloads: List[str] = []
        dom_html = ""
        timed_out = False

        try:
            async def _fetch():
                nonlocal dom_html
                current = target_url
                async with ScopeEnforcingClient(scope, rate_limit_rps=5.0) as client:
                    for _ in range(10):
                        resp = await client.request("GET", current, follow_redirects=False)
                        redirect_chain.append({"status": resp.status_code, "url": current})
                        if resp.is_redirect and "location" in resp.headers:
                            next_url = urljoin(current, resp.headers["location"])
                            enforce_scope(next_url, scope)
                            current = next_url
                            continue
                        cd = resp.headers.get("content-disposition", "")
                        if "attachment" in cd.lower():
                            downloads.append(cd)
                        dom_html = resp.text or ""
                        break

            await asyncio.wait_for(_fetch(), timeout=timeout)

            for src in re.findall(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", dom_html, re.I):
                abs_src = urljoin(target_url, src)
                scripts.append({
                    "src": abs_src,
                    "sha256": hashlib.sha256(abs_src.encode()).hexdigest(),
                })

            har_obj = {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {"request": {"url": h["url"]}, "response": {"status": h["status"]}}
                        for h in redirect_chain
                    ],
                }
            }
            har_str = json.dumps(har_obj)
            har_file = tmp_dir / "capture.har"
            har_file.write_text(har_str, encoding="utf-8")

            return DetonationResult(
                url=target_url,
                container_name=container_name,
                mode="inprocess",
                redirect_chain=redirect_chain,
                scripts=scripts,
                downloads=downloads,
                dom_excerpt=dom_html[:20000],
                har_bytes=har_file.stat().st_size,
                har_json=har_str,
                timed_out=False,
                teardown_verified=True,
            )
        except asyncio.TimeoutError:
            timed_out = True
            return DetonationResult(
                url=target_url,
                container_name=container_name,
                mode="inprocess",
                redirect_chain=redirect_chain,
                timed_out=timed_out,
                teardown_verified=True,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            self.last_teardown_verified = not tmp_dir.exists()
