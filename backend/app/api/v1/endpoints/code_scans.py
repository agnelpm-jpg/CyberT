"""
Code & Dependencies intake endpoint (hardened ZIP upload streaming, bomb/symlink protection,
and loopback-proxied Git SSRF containment).
"""
from __future__ import annotations

import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.core.config import settings
from app.core.egress_proxy import LoopbackEgressProxy
from app.core.http_client import ScopeEnforcingClient
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope
from app.core.validators import ValidationError, validate_url
from app.db.session import get_db
from app.models.finding import AuditLog, Finding, Severity
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.target import Target, TargetStatus
from app.modules.code import CodeModule
from app.schemas.schemas import CodeScanResponse, GitCodeScanRequest
from app.services.archive_safety import safe_extract_zip_file, stream_upload_to_tempfile
from app.services.cve_enrichment import enrich_cves
from app.services.dedup import deduplicate_raw_findings
from app.services.normalizer import normalize_finding

router = APIRouter()


def _validate_git_url(git_url: str) -> ScopeAllowlist:
    """
    Validate git URL against SSRF, internal networks, metadata endpoints,
    embedded credentials, malformed schemes, and CLI option injection.
    """
    cleaned = git_url.strip()
    if not cleaned or cleaned.startswith("-"):
        raise HTTPException(status_code=400, detail="Invalid git repository URL.")

    try:
        cleaned = validate_url(cleaned, allow_credentials=False)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scope = ScopeAllowlist(
        allowed_hosts=[hostname],
        allowed_ports={port},
        allow_internal=False,
    )
    try:
        enforce_scope(cleaned, scope)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    return scope


async def _execute_code_scan(
    source_dir: Path,
    target_name: str,
    db: AsyncSession,
    *,
    actor: str = "system",
    owner_id=None,
    ip_address: str = "unknown",
) -> CodeScanResponse:
    target = Target(
        owner_id=owner_id,
        name=target_name,
        domain="source.local",
        allowed_hosts=[],
        allowed_ports=[],
        allow_internal=False,
        status=TargetStatus.VERIFIED.value,
        verification_method="source_archive",
        verified_at=datetime.now(timezone.utc),
    )
    db.add(target)
    await db.flush()

    scan = Scan(
        target_id=target.id,
        owner_id=owner_id,
        mode=ScanMode.PASSIVE.value,
        modules=["code"],
        config={"source_dir": str(source_dir)},
        status=ScanStatus.RUNNING.value,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.flush()

    mod = CodeModule()
    scope = ScopeAllowlist(allowed_hosts=[], allowed_ports=set(), allow_internal=False)
    raw_findings = [f async for f in mod.run_async("", scope, "passive", {"source_dir": str(source_dir)})]

    persisted: List[Finding] = []
    for raw in deduplicate_raw_findings(raw_findings):
        f = normalize_finding(raw, scan, target)
        if f.cve_ids:
            enr = await enrich_cves(f.cve_ids, online=settings.CVE_ONLINE_ENRICHMENT)
            f.cvss_score = enr.cvss_score
            f.epss_score = enr.epss_score
            f.kev_listed = enr.kev_listed
        db.add(f)
        persisted.append(f)

    scan.status = ScanStatus.COMPLETED.value
    scan.completed_at = datetime.now(timezone.utc)
    scan.finding_count = len(persisted)
    scan.critical_count = sum(1 for f in persisted if f.severity_raw == Severity.CRITICAL.value)
    scan.high_count = sum(1 for f in persisted if f.severity_raw == Severity.HIGH.value)
    scan.module_results = {"code": {"status": "completed", "findings": len(raw_findings)}}

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="code_scan.completed",
        actor=actor,
        ip_address=ip_address,
        details={"target": target_name, "findings": len(persisted)},
    ))
    await db.commit()

    return CodeScanResponse(
        scan_id=scan.id,
        target_id=target.id,
        status=scan.status,
        finding_count=scan.finding_count,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
    )


@router.post("/zip", response_model=CodeScanResponse)
async def scan_zip_upload(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
):
    """Upload a .zip source archive and run SAST, Secrets, and SCA with streaming size/bomb/symlink limits."""
    ctx = get_auth_context(request)
    ensure_resource_access(request, ctx.user_id, write=True)

    zip_tmp: Path | None = None
    try:
        zip_tmp, _ = await stream_upload_to_tempfile(
            file,
            max_bytes=settings.MAX_UPLOAD_BYTES,
            suffix=".zip",
        )
        with tempfile.TemporaryDirectory(prefix="cybert_zip_") as tmpdir:
            tmp_path = Path(tmpdir)
            safe_extract_zip_file(zip_tmp, tmp_path)
            return await _execute_code_scan(
                tmp_path,
                Path(file.filename or "zip-upload").name,
                db,
                actor=ctx.actor,
                owner_id=ctx.user_id,
                ip_address=client_ip_from_request(request),
            )
    finally:
        if zip_tmp is not None:
            zip_tmp.unlink(missing_ok=True)


@router.post("/git", response_model=CodeScanResponse)
async def scan_git_repo(
    payload: GitCodeScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Clone a public http(s) git repository through the loopback SSRF-pinning proxy and scan."""
    ctx = get_auth_context(request)
    ensure_resource_access(request, ctx.user_id, write=True)

    scope = _validate_git_url(payload.git_url)

    base = payload.git_url.rstrip("/")
    preflight_url = f"{base}/info/refs?service=git-upload-pack"
    try:
        async with ScopeEnforcingClient(scope, rate_limit_rps=2.0, timeout=10.0) as client:
            await client.get(preflight_url)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception:
        pass

    _validate_git_url(payload.git_url)

    git_bin = shutil.which("git")
    if not git_bin:
        raise HTTPException(status_code=500, detail="git binary not available")

    with tempfile.TemporaryDirectory(prefix="cybert_git_") as tmpdir:
        async with LoopbackEgressProxy(scope) as proxy_url:
            res = await run_isolated_subprocess(
                [
                    git_bin,
                    "-c", f"http.proxy={proxy_url}",
                    "-c", f"https.proxy={proxy_url}",
                    "-c", "http.followRedirects=false",
                    "-c", "core.symlinks=false",
                    "-c", "protocol.allow=never",
                    "-c", "protocol.http.allow=always",
                    "-c", "protocol.https.allow=always",
                    "clone",
                    "--depth", "50",
                    "--",
                    payload.git_url.strip(),
                    tmpdir,
                ],
                timeout=120.0,
                cpu_secs=settings.SUBPROCESS_CPU_SECS,
                memory_mb=settings.SUBPROCESS_MEMORY_MB,
            )
        if res.timed_out:
            raise HTTPException(status_code=504, detail="git clone timed out.")
        if res.returncode != 0:
            raise HTTPException(status_code=400, detail="git clone failed.")

        return await _execute_code_scan(
            Path(tmpdir),
            payload.name,
            db,
            actor=ctx.actor,
            owner_id=ctx.user_id,
            ip_address=client_ip_from_request(request),
        )
