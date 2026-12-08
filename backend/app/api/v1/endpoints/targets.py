"""
Targets endpoints (hardened lifecycle & cryptographic ownership verification).

POST   /targets                 — register a new target (starts unverified)
GET    /targets                 — list targets
GET    /targets/{id}            — get target detail
POST   /targets/{id}/verify     — trigger ownership verification (dns_txt, file_token, signed_auth)
POST   /targets/{id}/auth-doc   — upload cryptographically signed auth (.json/.cauth) OR review-only evidence (.pdf/.png/.jpg)
POST   /targets/{id}/revoke     — revoke target verification
DELETE /targets/{id}            — remove target (cascades scans/findings)
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import (
    client_ip_from_request,
    ensure_resource_access,
    get_auth_context,
)
from app.core.config import settings
from app.core.ownership import (
    SignedAuthError,
    VerificationMethod,
    VerificationStatus,
    generate_verification_token,
    load_trusted_disk_signers,
    validate_evidence_magic_bytes,
    verify_ownership,
    verify_signed_authorization_bytes,
)
from app.core.scope import ScopeAllowlist
from app.db.session import get_db
from app.models.auth import TrustedSignerKey
from app.models.finding import AuditLog
from app.models.target import Target, TargetStatus
from app.schemas.schemas import (
    AuthDocumentUploadResponse,
    TargetCreate,
    TargetRead,
    TargetRevokeRequest,
    TargetVerifyRequest,
)
from app.services.archive_safety import read_bounded_upload_bytes
from app.services.storage import storage_service

router = APIRouter()

_SIGNED_ENVELOPE_EXTS = {".json", ".cauth"}
_REVIEW_EVIDENCE_EXTS = {".pdf", ".png", ".jpg", ".jpeg"}


async def _load_trusted_signers(db: AsyncSession) -> Dict[str, str]:
    signers = load_trusted_disk_signers()
    res = await db.execute(
        select(TrustedSignerKey).where(
            TrustedSignerKey.is_active.is_(True),
            TrustedSignerKey.revoked_at.is_(None),
        )
    )
    for rec in res.scalars().all():
        signers[rec.key_id] = rec.public_key_pem
    return signers


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
async def create_target(
    payload: TargetCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Register a new scan target. Status starts as UNVERIFIED."""
    ctx = get_auth_context(request)
    ensure_resource_access(request, ctx.user_id, write=True)

    if payload.allow_internal and not settings.ALLOW_INTERNAL_TARGETS:
        raise HTTPException(
            status_code=403,
            detail="Internal/loopback target scanning is disabled by server configuration (ALLOW_INTERNAL_TARGETS=false).",
        )

    target = Target(
        owner_id=ctx.user_id,
        name=payload.name,
        domain=payload.domain,
        description=payload.description,
        allowed_hosts=payload.allowed_hosts or [payload.domain],
        allowed_ips=payload.allowed_ips,
        allowed_ports=payload.allowed_ports,
        allow_internal=payload.allow_internal,
        rate_limit_rps=float(payload.rate_limit_rps) if payload.rate_limit_rps is not None else None,
        asset_criticality=payload.asset_criticality,
        verification_method=payload.verification_method.value,
        status=TargetStatus.UNVERIFIED.value,
    )
    db.add(target)
    await db.flush()
    target.verification_token = generate_verification_token(str(target.id))
    db.add(AuditLog(
        target_id=target.id,
        action="target.created",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"domain": target.domain, "allow_internal": target.allow_internal},
    ))
    await db.commit()
    await db.refresh(target)
    return target


async def _sync_expired_targets(targets: List[Target], db: AsyncSession) -> None:
    changed = False
    for t in targets:
        if t.status == TargetStatus.VERIFIED.value and t.is_expired:
            t.status = TargetStatus.EXPIRED.value
            db.add(AuditLog(
                target_id=t.id,
                action="target.expired",
                actor="system",
                details={"domain": t.domain},
            ))
            changed = True
    if changed:
        await db.commit()


@router.get("", response_model=List[TargetRead])
async def list_targets(
    request: Request,
    status_filter: Optional[TargetStatus] = Query(None, alias="status"),
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    stmt = select(Target).order_by(Target.created_at.desc()).limit(limit).offset(offset)
    if not ctx.is_global_admin and ctx.user_id is not None:
        stmt = stmt.where(Target.owner_id == ctx.user_id)
    if status_filter is not None and status_filter != TargetStatus.EXPIRED:
        stmt = stmt.where(Target.status == status_filter.value)
    result = await db.execute(stmt)
    rows = list(result.scalars().all())
    await _sync_expired_targets(rows, db)
    if status_filter == TargetStatus.EXPIRED:
        rows = [t for t in rows if t.status == TargetStatus.EXPIRED.value]
    return rows


@router.get("/{target_id}", response_model=TargetRead)
async def get_target(
    target_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    target = await db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=False)
    await _sync_expired_targets([target], db)
    return target


@router.post("/{target_id}/verify", response_model=TargetRead)
async def verify_target(
    target_id: uuid.UUID,
    payload: TargetVerifyRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Trigger ownership verification for a target.
    DNS TXT and file token execute live checks; signed_auth requires a cryptographically
    verified authorization envelope (`crypto_verified=True`).
    """
    ctx = get_auth_context(request)
    target = await db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)

    if target.status == TargetStatus.REVOKED.value:
        raise HTTPException(status_code=403, detail="Target verification has been revoked.")

    if target.is_verified:
        return target

    method = VerificationMethod(payload.method.value)
    scope = ScopeAllowlist(
        allowed_hosts=[target.domain],
        allowed_ports=set(target.allowed_ports or [80, 443]),
        allow_internal=bool(target.allow_internal and settings.ALLOW_INTERNAL_TARGETS),
    )

    result = await verify_ownership(
        target_id=str(target.id),
        domain=target.domain,
        method=method,
        scope=scope,
        token=target.verification_token,
        crypto_verified=bool(target.crypto_verified),
    )

    if result == VerificationStatus.VERIFIED:
        now = datetime.now(timezone.utc)
        target.status = TargetStatus.VERIFIED.value
        target.verified_at = now
        if target.verification_expires_at is None:
            target.verification_expires_at = now + timedelta(days=30)
        target.verification_method = method.value
        target.verification_evidence = {
            **(target.verification_evidence or {}),
            "verified_by": ctx.actor,
            "method": method.value,
            "verified_at": now.isoformat(),
        }
        db.add(AuditLog(
            target_id=target.id,
            action="target.verified",
            actor=ctx.actor,
            ip_address=client_ip_from_request(request),
            details={"method": method.value, "domain": target.domain},
        ))
        await db.commit()
        await db.refresh(target)
        return target

    target.status = TargetStatus.PENDING.value
    await db.commit()
    raise HTTPException(
        status_code=400,
        detail=(
            f"Verification failed via {method.value}. "
            f"Publish token '{target.verification_token}' or upload a signed cryptographic authorization envelope."
        ),
    )


@router.post("/{target_id}/auth-doc", response_model=AuthDocumentUploadResponse)
async def upload_auth_doc(
    target_id: uuid.UUID,
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
):
    """
    Upload authorization proof for a target:
      - `.json` / `.cauth`: Verified cryptographically (Ed25519 signature + trusted signer key +
        expiry + domain/hosts scope). Marks target `verified` with `crypto_verified=True`.
      - `.pdf` / `.png` / `.jpg` / `.jpeg`: Validates real file magic bytes and stores evidence
        in `pending` status ONLY (never marks target `verified`).
    """
    ctx = get_auth_context(request)
    target = await db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)

    if target.status == TargetStatus.REVOKED.value:
        raise HTTPException(status_code=403, detail="Target verification has been revoked.")

    filename = Path(file.filename or "authorization.json").name
    ext = Path(filename).suffix.lower()
    if ext not in _SIGNED_ENVELOPE_EXTS and ext not in _REVIEW_EVIDENCE_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported authorization document type {ext!r}. Allowed: {sorted(_SIGNED_ENVELOPE_EXTS | _REVIEW_EVIDENCE_EXTS)}",
        )

    content = await read_bounded_upload_bytes(file, max_bytes=settings.MAX_AUTH_DOC_BYTES)
    sha256_digest = hashlib.sha256(content).hexdigest()
    safe_key = f"auth-docs/{target_id}/{uuid.uuid4().hex[:8]}_{Path(filename).stem[:40]}{ext}"

    if ext in _SIGNED_ENVELOPE_EXTS:
        signers = await _load_trusted_signers(db)
        try:
            res = verify_signed_authorization_bytes(
                content,
                expected_domain=target.domain,
                expected_target_id=str(target.id),
                expected_hosts=target.allowed_hosts or [target.domain],
                public_keys_by_id=signers,
            )
        except SignedAuthError as exc:
            db.add(AuditLog(
                target_id=target.id,
                action="target.signed_auth_rejected",
                actor=ctx.actor,
                ip_address=client_ip_from_request(request),
                status="denied",
                details={"reason": str(exc), "sha256": sha256_digest},
            ))
            await db.commit()
            raise HTTPException(status_code=400, detail=f"Signed authorization rejected: {exc}")

        storage_ref = storage_service.put_bytes(
            safe_key,
            content,
            content_type="application/json",
        )
        now = datetime.now(timezone.utc)
        target.status = TargetStatus.VERIFIED.value
        target.verified_at = now
        target.verification_expires_at = res.expires_at
        target.verification_method = VerificationMethod.SIGNED_AUTH.value
        target.crypto_verified = True
        target.auth_document_ref = storage_ref
        target.verification_evidence = {
            "key_id": res.key_id,
            "issuer": res.issuer,
            "sha256": res.sha256,
            "expires_at": res.expires_at.isoformat(),
            "allowed_modes": res.allowed_modes,
        }

        db.add(AuditLog(
            target_id=target.id,
            action="target.verified_signed_auth",
            actor=ctx.actor,
            ip_address=client_ip_from_request(request),
            details={"key_id": res.key_id, "issuer": res.issuer, "sha256": sha256_digest},
        ))
        await db.commit()

        return AuthDocumentUploadResponse(
            target_id=target.id,
            status=target.status,
            crypto_verified=True,
            storage_ref=storage_ref,
            sha256=sha256_digest,
            message="Cryptographically signed authorization verified. Target marked as verified.",
        )

    # Non-cryptographic document evidence upload (.pdf/.png/.jpg): validate magic bytes & keep PENDING
    if not validate_evidence_magic_bytes(content, ext):
        raise HTTPException(
            status_code=400,
            detail=f"Uploaded file content does not match expected {ext} file signature.",
        )

    storage_ref = storage_service.put_bytes(
        safe_key,
        content,
        content_type=file.content_type or "application/octet-stream",
    )
    target.status = TargetStatus.PENDING.value
    target.crypto_verified = False
    target.auth_document_ref = storage_ref
    target.verification_evidence = {
        "evidence_file": filename,
        "sha256": sha256_digest,
        "review_required": True,
    }
    db.add(AuditLog(
        target_id=target.id,
        action="target.auth_evidence_uploaded",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"file": filename, "sha256": sha256_digest, "status": "pending"},
    ))
    await db.commit()

    return AuthDocumentUploadResponse(
        target_id=target.id,
        status=target.status,
        crypto_verified=False,
        storage_ref=storage_ref,
        sha256=sha256_digest,
        message=(
            "Authorization document archived for review (status=pending). "
            "Upload a cryptographically signed .json/.cauth envelope or complete DNS TXT/file token verification to verify."
        ),
    )


@router.post("/{target_id}/revoke", response_model=TargetRead)
async def revoke_target(
    target_id: uuid.UUID,
    payload: TargetRevokeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Revoke verification for a target, blocking further scans."""
    ctx = get_auth_context(request)
    target = await db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)

    now = datetime.now(timezone.utc)
    target.status = TargetStatus.REVOKED.value
    target.verification_expires_at = now
    db.add(AuditLog(
        target_id=target.id,
        action="target.revoked",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"reason": payload.reason},
    ))
    await db.commit()
    await db.refresh(target)
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(
    target_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    target = await db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)
    db.add(AuditLog(
        target_id=None,
        action="target.deleted",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"deleted_target_id": str(target.id), "domain": target.domain},
    ))
    await db.delete(target)
    await db.commit()
