"""
Plug-and-play quick scan endpoint (hardened verification, scope, strict schema & orchestration).
"""
from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.core.config import settings
from app.core.ownership import (
    VerificationMethod,
    VerificationStatus,
    generate_verification_token,
    verify_ownership,
)
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope
from app.core.validators import validate_report_name
from app.db.session import get_db
from app.models.finding import AuditLog
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.target import Target, TargetStatus
from app.modules import resolve_depth_plan
from app.modules.ports import TOP_PORTS
from app.schemas.schemas import QuickScanRequest, QuickScanResponse
from app.services.reporter import save_report_bundle
from app.services.scan_runner import enforce_target_ready_for_scan, execute_scan_with_session
from app.services.storage import storage_service

router = APIRouter()


def _is_internal_host(hostname: str) -> bool:
    if hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(hostname)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


async def _find_verified_target_for_host(
    db: AsyncSession,
    hostname: str,
    target_id: Optional[uuid.UUID],
    owner_id: Optional[uuid.UUID],
    is_admin: bool,
) -> Optional[Target]:
    if target_id is not None:
        t = await db.get(Target, target_id)
        if not t:
            raise HTTPException(status_code=404, detail="Target not found.")
        return t

    stmt = select(Target).where(
        Target.domain == hostname,
        Target.status == TargetStatus.VERIFIED.value,
    )
    if not is_admin and owner_id is not None:
        stmt = stmt.where(Target.owner_id == owner_id)
    res = await db.execute(stmt)
    return res.scalars().first()


@router.post("", response_model=QuickScanResponse)
async def quick_scan(
    payload: QuickScanRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Plug-and-play scan against a verified target (strict schema & orchestration)."""
    ctx = get_auth_context(request)
    ensure_resource_access(request, ctx.user_id, write=True)

    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Explicit operator authorization (authorized=true) is required.")

    parsed = urlparse(payload.url)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_internal = _is_internal_host(hostname)

    if is_internal and not settings.ALLOW_INTERNAL_TARGETS:
        raise HTTPException(
            status_code=403,
            detail="Internal/loopback target scanning is disabled by server configuration.",
        )

    target = await _find_verified_target_for_host(
        db,
        hostname,
        payload.target_id,
        ctx.user_id,
        ctx.is_global_admin,
    )
    if target is not None:
        ensure_resource_access(request, target.owner_id, write=True)

    depth_val = payload.depth.value
    if target is None:
        stmt = select(Target).where(
            Target.domain == hostname,
            Target.status.in_([TargetStatus.UNVERIFIED.value, TargetStatus.PENDING.value]),
        )
        if not ctx.is_global_admin and ctx.user_id is not None:
            stmt = stmt.where(Target.owner_id == ctx.user_id)
        target = (await db.execute(stmt)).scalars().first()

        if target is None:
            allowed_ports = {80, 443, port}
            if depth_val in ("standard", "deep", "max"):
                allowed_ports.update(TOP_PORTS)
            target = Target(
                owner_id=ctx.user_id,
                name=f"{hostname}:{port}",
                domain=hostname,
                allowed_hosts=[hostname],
                allowed_ips=[hostname] if _is_ip(hostname) else [],
                allowed_ports=sorted(allowed_ports),
                allow_internal=(is_internal and settings.ALLOW_INTERNAL_TARGETS),
                status=TargetStatus.UNVERIFIED.value,
                verification_method=(
                    payload.verification_method.value
                    if payload.verification_method
                    else VerificationMethod.DNS_TXT.value
                ),
            )
            db.add(target)
            await db.flush()
            target.verification_token = generate_verification_token(str(target.id))
            await db.commit()
            await db.refresh(target)

    deny_reason = enforce_target_ready_for_scan(target)
    if deny_reason:
        if payload.verification_method is not None and target.status != TargetStatus.REVOKED.value:
            method = VerificationMethod(payload.verification_method.value)
            verify_scope = ScopeAllowlist(
                allowed_hosts=target.allowed_hosts or [hostname],
                allowed_ips=target.allowed_ips or [],
                allowed_ports=set(target.allowed_ports or [80, 443, port]),
                allow_internal=bool(target.allow_internal and settings.ALLOW_INTERNAL_TARGETS),
            )
            ver_status = await verify_ownership(
                target_id=str(target.id),
                domain=target.domain,
                method=method,
                scope=verify_scope,
                token=target.verification_token,
            )
            if ver_status == VerificationStatus.VERIFIED:
                now = datetime.now(timezone.utc)
                target.status = TargetStatus.VERIFIED.value
                target.verified_at = now
                target.verification_expires_at = now + timedelta(days=30)
                target.verification_method = method.value
                db.add(AuditLog(
                    target_id=target.id,
                    action="target.verified",
                    actor=ctx.actor,
                    ip_address=client_ip_from_request(request),
                    details={"method": method.value, "domain": target.domain, "via": "quick_scan"},
                ))
                await db.flush()

        if enforce_target_ready_for_scan(target) is not None:
            await db.commit()
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Target ownership for {hostname!r} is not verified "
                    f"(target_id={target.id}, token={target.verification_token}). "
                    "Publish DNS TXT _cybert-verify.<domain>, host /.well-known/cybert-verify.txt, "
                    "or upload a cryptographically signed authorization envelope to POST /api/v1/targets/{id}/auth-doc."
                ),
            )

    scope = ScopeAllowlist(
        allowed_hosts=target.allowed_hosts or [target.domain],
        allowed_ips=target.allowed_ips or [],
        allowed_ports=set(target.allowed_ports or [80, 443, port]),
        allow_internal=bool(target.allow_internal and settings.ALLOW_INTERNAL_TARGETS),
    )
    try:
        enforce_scope(payload.url, scope)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    modules, scan_mode = resolve_depth_plan(depth_val)
    scan = Scan(
        target_id=target.id,
        owner_id=target.owner_id or ctx.user_id,
        mode=scan_mode,
        modules=modules,
        config={"depth": depth_val, "target_url": payload.url},
        active_confirmed=(scan_mode == ScanMode.ACTIVE.value and payload.authorized),
        status=ScanStatus.QUEUED.value,
    )
    db.add(scan)
    await db.flush()

    persisted = await execute_scan_with_session(db, scan, target, actor=ctx.actor)

    folder = validate_report_name(payload.output_name)
    out_dir = Path(settings.REPORTS_DIR) / folder
    bundle = save_report_bundle(
        output_dir=out_dir,
        target_name=target.name,
        target_url=payload.url,
        scan_id=str(scan.id),
        mode=scan.mode,
        depth=depth_val,
        findings=persisted,
        scan_status=scan.status,
        module_results=scan.module_results,
        error_message=scan.error_message,
        verification_method=target.verification_method,
    )

    html_bytes = Path(bundle["html_path"]).read_bytes()
    storage_service.put_bytes(f"reports/{folder}/{scan.id}.html", html_bytes, content_type="text/html")

    return QuickScanResponse(
        scan_id=scan.id,
        target_id=target.id,
        url=payload.url,
        depth=depth_val,
        status=scan.status,
        finding_count=scan.finding_count,
        critical_count=scan.critical_count,
        high_count=scan.high_count,
        html_report_path=bundle["html_path"],
        json_report_path=bundle["json_path"],
    )
