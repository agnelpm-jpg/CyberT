"""
Authentication, session, API key management, trusted signer, and system health endpoints.
"""
from __future__ import annotations

import secrets
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import (
    AuthContext,
    client_ip_from_request,
    get_auth_context,
    require_role,
)
from app.core.config import settings
from app.core.passwords import (
    generate_api_key,
    hash_password,
    hash_secret_token,
    verify_password,
)
from app.core.rate_limit import auth_rate_limiter
from app.db.session import get_db
from app.models.auth import ApiKeyRecord, AuthSession, OperatorUser, TrustedSignerKey, UserRole
from app.models.finding import AuditLog
from app.schemas.schemas import (
    ApiKeyCreateRequest,
    ApiKeyCreatedResponse,
    ApiKeyRead,
    LoginRequest,
    TrustedSignerCreateRequest,
    TrustedSignerRead,
    UserCreateRequest,
    UserRead,
)

public_router = APIRouter()
protected_router = APIRouter()


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@public_router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate an operator and issue a secure HttpOnly session cookie + CSRF token."""
    ip_addr = client_ip_from_request(request)
    rate_key = f"{ip_addr}:{payload.username.lower()}"
    limited, retry_after = auth_rate_limiter.is_limited(
        "login_fail",
        rate_key,
        limit=settings.AUTH_RATE_LIMIT_MAX_ATTEMPTS,
        window_secs=settings.AUTH_RATE_LIMIT_WINDOW_SECS,
    )
    if limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = (
        await db.execute(select(OperatorUser).where(OperatorUser.username == payload.username))
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if user is None or not user.is_active:
        auth_rate_limiter.record_event("login_fail", rate_key, window_secs=settings.AUTH_RATE_LIMIT_WINDOW_SECS)
        db.add(AuditLog(
            action="auth.login_failed",
            actor=payload.username,
            ip_address=ip_addr,
            status="denied",
            details={"reason": "invalid_credentials"},
        ))
        await db.commit()
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    locked_until = _ensure_utc(user.locked_until)
    if locked_until and locked_until > now:
        raise HTTPException(
            status_code=429,
            detail="Account is temporarily locked due to repeated failed attempts.",
            headers={"Retry-After": str(int((locked_until - now).total_seconds()) + 1)},
        )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = now + timedelta(minutes=5)
        auth_rate_limiter.record_event("login_fail", rate_key, window_secs=settings.AUTH_RATE_LIMIT_WINDOW_SECS)
        db.add(AuditLog(
            action="auth.login_failed",
            actor=user.username,
            ip_address=ip_addr,
            status="denied",
            details={"attempts": user.failed_login_attempts},
        ))
        await db.commit()
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    raw_session = secrets.token_urlsafe(32)
    raw_csrf = secrets.token_urlsafe(24)
    expires_at = now + timedelta(hours=max(1, settings.SESSION_TTL_HOURS))

    sess = AuthSession(
        user_id=user.id,
        token_hash=hash_secret_token(raw_session),
        csrf_token_hash=hash_secret_token(raw_csrf),
        expires_at=expires_at,
        ip_address=ip_addr,
        user_agent=(request.headers.get("user-agent") or "")[:240],
    )
    db.add(sess)
    db.add(AuditLog(
        action="auth.login_success",
        actor=f"session:{user.username}",
        ip_address=ip_addr,
        status="success",
        details={"role": user.role},
    ))
    await db.commit()

    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        samesite="lax",
        secure=(settings.APP_ENV.lower() == "production"),
        max_age=int(settings.SESSION_TTL_HOURS * 3600),
        path="/api",
    )
    return {
        "username": user.username,
        "role": user.role,
        "expires_at": expires_at.isoformat(),
        "csrf_token": raw_csrf,
    }


@protected_router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Revoke current session cookie if present."""
    sess_id = getattr(request.state, "auth_session_id", None)
    ctx = get_auth_context(request)
    if sess_id:
        sess = await db.get(AuthSession, sess_id)
        if sess and sess.revoked_at is None:
            sess.revoked_at = datetime.now(timezone.utc)
    db.add(AuditLog(
        action="auth.logout",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={},
    ))
    await db.commit()
    response.delete_cookie(settings.SESSION_COOKIE_NAME, path="/api")
    return {"status": "logged_out"}


@protected_router.post("/refresh")
async def refresh_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Rotate active session cookie and CSRF secret."""
    sess_id = getattr(request.state, "auth_session_id", None)
    if not sess_id:
        raise HTTPException(status_code=400, detail="Session refresh requires cookie session authentication.")
    sess = await db.get(AuthSession, sess_id)
    now = datetime.now(timezone.utc)
    if not sess or sess.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Session is invalid or revoked.")

    raw_session = secrets.token_urlsafe(32)
    raw_csrf = secrets.token_urlsafe(24)
    expires_at = now + timedelta(hours=max(1, settings.SESSION_TTL_HOURS))
    sess.token_hash = hash_secret_token(raw_session)
    sess.csrf_token_hash = hash_secret_token(raw_csrf)
    sess.expires_at = expires_at
    await db.commit()

    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=raw_session,
        httponly=True,
        samesite="lax",
        secure=(settings.APP_ENV.lower() == "production"),
        max_age=int(settings.SESSION_TTL_HOURS * 3600),
        path="/api",
    )
    return {"expires_at": expires_at.isoformat(), "csrf_token": raw_csrf}


@protected_router.get("/me")
async def get_me(request: Request):
    ctx = get_auth_context(request)
    return {
        "actor": ctx.actor,
        "role": ctx.role,
        "user_id": str(ctx.user_id) if ctx.user_id else None,
        "auth_method": ctx.auth_method,
    }


@protected_router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    _: AuthContext = Depends(require_role(UserRole.ADMIN.value)),
    db: AsyncSession = Depends(get_db),
):
    """Admin-only: create an operator or viewer account."""
    existing = (
        await db.execute(select(OperatorUser).where(OperatorUser.username == payload.username))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists.")

    try:
        pw_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    user = OperatorUser(
        username=payload.username,
        email=payload.email,
        password_hash=pw_hash,
        role=payload.role.value,
        is_active=True,
    )
    db.add(user)
    await db.flush()
    db.add(AuditLog(
        action="auth.user_created",
        actor=get_auth_context(request).actor,
        ip_address=client_ip_from_request(request),
        details={"username": user.username, "role": user.role},
    ))
    await db.commit()
    await db.refresh(user)
    return user


@protected_router.post("/api-keys", response_model=ApiKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_role(UserRole.ADMIN.value, UserRole.OPERATOR.value)),
    db: AsyncSession = Depends(get_db),
):
    """Create a hashed, expiring API key; plaintext key is returned only once."""
    if not ctx.is_global_admin and payload.role.value == UserRole.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may mint admin API keys.")

    raw_key, key_prefix, key_digest = generate_api_key()
    ttl = payload.ttl_days or settings.API_KEY_DEFAULT_TTL_DAYS
    expires_at = datetime.now(timezone.utc) + timedelta(days=ttl)

    rec = ApiKeyRecord(
        user_id=ctx.user_id,
        name=payload.name,
        key_prefix=key_prefix,
        key_hash=key_digest,
        role=payload.role.value,
        expires_at=expires_at,
    )
    db.add(rec)
    await db.flush()
    db.add(AuditLog(
        action="auth.api_key_created",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"key_prefix": key_prefix, "role": rec.role, "expires_at": expires_at.isoformat()},
    ))
    await db.commit()
    await db.refresh(rec)

    return ApiKeyCreatedResponse(
        id=rec.id,
        name=rec.name,
        key_prefix=rec.key_prefix,
        role=rec.role,
        expires_at=rec.expires_at,
        revoked_at=rec.revoked_at,
        last_used_at=rec.last_used_at,
        created_at=rec.created_at,
        raw_key=raw_key,
    )


@protected_router.get("/api-keys", response_model=List[ApiKeyRead])
async def list_api_keys(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    ctx = get_auth_context(request)
    stmt = select(ApiKeyRecord).order_by(ApiKeyRecord.created_at.desc())
    if not ctx.is_global_admin and ctx.user_id is not None:
        stmt = stmt.where(ApiKeyRecord.user_id == ctx.user_id)
    res = await db.execute(stmt)
    return res.scalars().all()


@protected_router.post("/api-keys/{key_id}/rotate", response_model=ApiKeyCreatedResponse)
async def rotate_api_key(
    key_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_role(UserRole.ADMIN.value, UserRole.OPERATOR.value)),
    db: AsyncSession = Depends(get_db),
):
    old_rec = await db.get(ApiKeyRecord, key_id)
    if not old_rec:
        raise HTTPException(status_code=404, detail="API key not found.")
    if not ctx.is_global_admin and old_rec.user_id != ctx.user_id:
        raise HTTPException(status_code=403, detail="Cannot rotate another user's API key.")

    now = datetime.now(timezone.utc)
    old_rec.revoked_at = now
    raw_key, key_prefix, key_digest = generate_api_key()
    expires_at = now + timedelta(days=settings.API_KEY_DEFAULT_TTL_DAYS)
    new_rec = ApiKeyRecord(
        user_id=old_rec.user_id,
        name=old_rec.name,
        key_prefix=key_prefix,
        key_hash=key_digest,
        role=old_rec.role,
        expires_at=expires_at,
    )
    db.add(new_rec)
    await db.flush()
    db.add(AuditLog(
        action="auth.api_key_rotated",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"revoked_prefix": old_rec.key_prefix, "new_prefix": key_prefix},
    ))
    await db.commit()
    await db.refresh(new_rec)
    return ApiKeyCreatedResponse(
        id=new_rec.id,
        name=new_rec.name,
        key_prefix=new_rec.key_prefix,
        role=new_rec.role,
        expires_at=new_rec.expires_at,
        revoked_at=new_rec.revoked_at,
        last_used_at=new_rec.last_used_at,
        created_at=new_rec.created_at,
        raw_key=raw_key,
    )


@protected_router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_role(UserRole.ADMIN.value, UserRole.OPERATOR.value)),
    db: AsyncSession = Depends(get_db),
):
    rec = await db.get(ApiKeyRecord, key_id)
    if not rec:
        raise HTTPException(status_code=404, detail="API key not found.")
    if not ctx.is_global_admin and rec.user_id != ctx.user_id:
        raise HTTPException(status_code=403, detail="Cannot revoke another user's API key.")
    rec.revoked_at = datetime.now(timezone.utc)
    db.add(AuditLog(
        action="auth.api_key_revoked",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"key_prefix": rec.key_prefix},
    ))
    await db.commit()


@protected_router.post("/signers", response_model=TrustedSignerRead, status_code=status.HTTP_201_CREATED)
async def register_trusted_signer(
    payload: TrustedSignerCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_role(UserRole.ADMIN.value)),
    db: AsyncSession = Depends(get_db),
):
    """Admin-only: register a trusted Ed25519 public key for signed authorization verification."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        pub = serialization.load_pem_public_key(payload.public_key_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("Only Ed25519 public keys are supported.")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Ed25519 PEM public key: {exc}")

    existing = (
        await db.execute(select(TrustedSignerKey).where(TrustedSignerKey.key_id == payload.key_id))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Signer key_id already registered.")

    rec = TrustedSignerKey(
        key_id=payload.key_id,
        name=payload.name,
        algorithm="ed25519",
        public_key_pem=payload.public_key_pem.strip(),
        is_active=True,
        created_by=ctx.actor,
    )
    db.add(rec)
    await db.flush()
    db.add(AuditLog(
        action="auth.signer_registered",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"key_id": rec.key_id, "name": rec.name},
    ))
    await db.commit()
    await db.refresh(rec)
    return rec


@protected_router.get("/signers", response_model=List[TrustedSignerRead])
async def list_trusted_signers(
    _: AuthContext = Depends(require_role(UserRole.ADMIN.value, UserRole.OPERATOR.value)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(TrustedSignerKey).order_by(TrustedSignerKey.created_at.desc()))
    return res.scalars().all()


@protected_router.delete("/signers/{signer_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_trusted_signer(
    signer_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_role(UserRole.ADMIN.value)),
    db: AsyncSession = Depends(get_db),
):
    """Admin-only: revoke a trusted Ed25519 signing public key."""
    rec = await db.get(TrustedSignerKey, signer_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Signer key not found.")
    rec.is_active = False
    rec.revoked_at = datetime.now(timezone.utc)
    db.add(AuditLog(
        action="auth.signer_revoked",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"key_id": rec.key_id},
    ))
    await db.commit()


@protected_router.get("/system-health")
async def get_system_health(
    _: AuthContext = Depends(require_role(UserRole.ADMIN.value, UserRole.OPERATOR.value)),
):
    """Authenticated system readiness & external tool availability telemetry."""
    tools = {
        name: bool(shutil.which(name) or (name == "testssl.sh" and shutil.which("testssl")))
        for name in ("git", "nmap", "nuclei", "semgrep", "gitleaks", "osv-scanner", "testssl.sh")
    }
    return {
        "app_env": settings.APP_ENV,
        "strict_verify": settings.STRICT_VERIFY,
        "allow_internal_targets": settings.ALLOW_INTERNAL_TARGETS,
        "in_docker": settings.in_docker,
        "rate_limit_stress_docker_only": settings.RATE_LIMIT_STRESS_DOCKER_ONLY,
        "max_concurrent_scans": settings.MAX_CONCURRENT_SCANS,
        "tools": tools,
    }
