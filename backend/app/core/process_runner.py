"""
Isolated subprocess execution utilities for external scanners & git clones.

Applies:
  - Sanitized minimal environment (never leaks SECRET_KEY, API_KEYS, or DB secrets)
  - POSIX resource limits (RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, bounded RLIMIT_AS)
  - Separate process session (`start_new_session=True`) so timeouts/cancellations
    terminate the entire subprocess tree via `os.killpg`
  - Bounded stdout/stderr memory capture
"""
from __future__ import annotations

import asyncio
import os
import signal
from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Sequence


_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "HOME", "TMPDIR", "TERM", "SSL_CERT_FILE", "SSL_CERT_DIR")


@dataclass(frozen=True)
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def build_sanitized_env(extra_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Create a minimal environment dictionary stripping application secrets."""
    env: Dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val
    if "PATH" not in env:
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if extra_env:
        for k, v in extra_env.items():
            if v is not None:
                env[str(k)] = str(v)
    return env


def _make_preexec_fn(
    *,
    cpu_secs: int,
    memory_mb: int,
    fsize_mb: int,
    nofile: int,
):
    def _apply_limits() -> None:
        try:
            import resource

            if cpu_secs > 0:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_secs, cpu_secs))
            if fsize_mb > 0:
                max_bytes = fsize_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_FSIZE, (max_bytes, max_bytes))
            if nofile > 0:
                soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                target = min(nofile, hard) if hard != resource.RLIM_INFINITY else nofile
                resource.setrlimit(resource.RLIMIT_NOFILE, (min(target, soft) if soft != resource.RLIM_INFINITY else target, hard))
            if memory_mb > 0:
                mem_bytes = memory_mb * 1024 * 1024
                soft, hard = resource.getrlimit(resource.RLIMIT_AS)
                if hard == resource.RLIM_INFINITY or mem_bytes <= hard:
                    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, hard))
        except Exception:
            # Resource clamping should remain best-effort on constrained hosts
            pass

    return _apply_limits


def _kill_process_group(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


async def _read_bounded(stream: Optional[asyncio.StreamReader], max_bytes: int) -> bytes:
    if stream is None:
        return b""
    chunks = bytearray()
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        remaining = max_bytes - len(chunks)
        if remaining > 0:
            chunks.extend(chunk[:remaining])
    return bytes(chunks)


async def run_isolated_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Optional[str] = None,
    timeout: float = 120.0,
    extra_env: Optional[Mapping[str, str]] = None,
    cpu_secs: int = 120,
    memory_mb: int = 1024,
    fsize_mb: int = 128,
    nofile: int = 256,
    max_output_bytes: int = 5 * 1024 * 1024,
) -> SubprocessResult:
    """Execute a binary directly (`shell=False`) inside an isolated process group with limits."""
    env = build_sanitized_env(extra_env)
    preexec = _make_preexec_fn(
        cpu_secs=cpu_secs,
        memory_mb=memory_mb,
        fsize_mb=fsize_mb,
        nofile=nofile,
    )
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=cwd,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
        preexec_fn=preexec,
    )

    timed_out = False
    try:
        out_task = asyncio.create_task(_read_bounded(proc.stdout, max_output_bytes))
        err_task = asyncio.create_task(_read_bounded(proc.stderr, max_output_bytes))
        wait_task = asyncio.create_task(proc.wait())
        await asyncio.wait_for(asyncio.gather(out_task, err_task, wait_task), timeout=timeout)
        stdout_b = out_task.result()
        stderr_b = err_task.result()
    except asyncio.TimeoutError:
        timed_out = True
        _kill_process_group(proc)
        await proc.wait()
        stdout_b = b""
        stderr_b = b"Subprocess timed out and process group was terminated."
    except asyncio.CancelledError:
        _kill_process_group(proc)
        try:
            await proc.wait()
        except Exception:
            pass
        raise

    return SubprocessResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout_b.decode("utf-8", errors="ignore"),
        stderr=stderr_b.decode("utf-8", errors="ignore"),
        timed_out=timed_out,
    )
