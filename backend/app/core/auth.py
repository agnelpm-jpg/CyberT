"""
Authentication & authorization dependencies for CyberT API v1.

Supports:
  1. Database-backed hashed API keys (`ApiKeyRecord`, SHA-256 hashed, prefix-indexed, expiring/revocable).
  2. Database-backed HttpOnly operator sessions (`AuthSession` + CSRF token validation on mutations).
  3. Configured static `settings.API_KEYS` (hashed at verification time using SHA-256 + hmac.compare_digest).

Security controls:
  - Fails closed (`503`) if `API_AUTH_ENABLED=True` and zero active API keys or sessions exist.
  - Rate-limits repeated authentication failures (`429`) per client IP.
  - Role-based & resource-ownership helpers (`require_role`, `ensure_resource_access`).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.passwords import constant_time_equal, hash_secret_token
from app.core.rate_limit import auth_rate_limiter
from app.db.session import get_db
from app.models.auth import ApiKeyRecord, AuthSession, OperatorUser, UserRole
from app.models.finding import AuditLog


@dataclass(frozen=True)
class AuthContext:
    actor: str
    role: str = UserRole.OPERATOR.value
    user_id: Optional[uuid.UUID] = None
    auth_method: str = "api_key"
    key_prefix: Optional[str] = None
    is_global_admin: bool = False


def client_ip_from_request(request: Optional[Request]) -> str:
    if request is None or request.client is None:
        return "unknown"
    return request.client.host or "unknown"


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None


def _env_key_matches(presented: str, configured_keys: list[str]) -> bool:
    presented_digest = hash_secret_token(presented)
    for key in configured_keys:
        if key and constant_time_equal(presented_digest, hash_secret_token(key)):
            return True
    return False


async def _record_auth_failure(
    db: AsyncSession,
    ip_addr: str,
    reason: str,
    token_hint: Optional[str] = None,
) -> None:
    auth_rate_limiter.record_event(
        "api_auth_fail",
        ip_addr,
        window_secs=settings.AUTH_RATE_LIMIT_WINDOW_SECS,
    )
    try:
        db.add(AuditLog(
            action="auth.failed",
            actor="anonymous",
            ip_address=ip_addr,
            status="denied",
            details={"reason": reason, "hint": token_hint},
        ))
        await db.commit()
    except Exception:
        await db.rollback()


async def require_api_key(
    request: Request,
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None),
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
    db: AsyncSession = Depends(get_db),
) -> str:
    """Validate API key (`X-API-Key` / `Authorization: Bearer`) or signed `HttpOnly` session cookie."""
    ip_addr = client_ip_from_request(request)

    if not settings.API_AUTH_ENABLED:
        ctx = AuthContext(
            actor="anonymous-dev",
            role=UserRole.ADMIN.value,
            auth_method="disabled",
            is_global_admin=True,
        )
        request.state.actor = ctx.actor
        request.state.auth_ctx = ctx
        return ctx.actor

    limited, retry_after = auth_rate_limiter.is_limited(
        "api_auth_fail",
        ip_addr,
        limit=settings.AUTH_RATE_LIMIT_MAX_ATTEMPTS,
        window_secs=settings.AUTH_RATE_LIMIT_WINDOW_SECS,
    )
    if limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed authentication attempts. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    configured_env_keys = [k for k in (settings.API_KEYS or []) if k]
    db_active_keys_count = 0
    db_active_sessions_count = 0
    try:
        now = datetime.now(timezone.utc)
        db_active_keys_count = (
            await db.execute(
                select(func.count(ApiKeyRecord.id)).where(
                    ApiKeyRecord.revoked_at.is_(None)
                )
            )
        ).scalar_one() or 0
        db_active_sessions_count = (
            await db.execute(
                select(func.count(AuthSession.id)).where(
                    AuthSession.revoked_at.is_(None),
                    AuthSession.expires_at > now,
                )
            )
        ).scalar_one() or 0
    except Exception:
        db_active_keys_count = 0
        db_active_sessions_count = 0

    if not configured_env_keys and db_active_keys_count == 0 and db_active_sessions_count == 0:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is enabled, but no active API keys or operator sessions are configured.",
        )

    token = (x_api_key or _extract_bearer_token(authorization) or "").strip()
    if token:
        # 1. Check DB-backed hashed API key first
        digest = hash_secret_token(token)
        rec = (
            await db.execute(select(ApiKeyRecord).where(ApiKeyRecord.key_hash == digest))
        ).scalar_one_or_none()
        if rec is not None:
            now = datetime.now(timezone.utc)
            exp = _ensure_utc(rec.expires_at)
            if rec.revoked_at is not None or (exp is not None and exp <= now):
                await _record_auth_failure(db, ip_addr, "revoked_or_expired_api_key", rec.key_prefix)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API key is expired or revoked.",
                    headers={"WWW-Authenticate": "Bearer"},
                )

            user_role = rec.role
            user_id = rec.user_id
            actor = f"key:{rec.key_prefix}"
            if user_id is not None:
                user = await db.get(OperatorUser, user_id)
                if user is None or not user.is_active:
                    await _record_auth_failure(db, ip_addr, "inactive_key_owner", rec.key_prefix)
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="API key owner account is disabled.",
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                user_role = user.role
                actor = f"user:{user.username}"

            rec.last_used_at = now
            await db.flush()
            ctx = AuthContext(
                actor=actor,
                role=user_role,
                user_id=user_id,
                auth_method="db_api_key",
                key_prefix=rec.key_prefix,
                is_global_admin=(user_role == UserRole.ADMIN.value),
            )
            request.state.actor = ctx.actor
            request.state.auth_ctx = ctx
            return ctx.actor

        # 2. Check configured static env API_KEYS (hashed comparison)
        if configured_env_keys and _env_key_matches(token, configured_env_keys):
            key_fp = hash_secret_token(token)[:12]
            ctx = AuthContext(
                actor=f"api-key:{key_fp}",
                role=UserRole.ADMIN.value,
                auth_method="env_api_key",
                is_global_admin=True,
            )
            request.state.actor = ctx.actor
            request.state.auth_ctx = ctx
            return ctx.actor

        await _record_auth_failure(db, ip_addr, "invalid_api_key", token[:8])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 3. Check session cookie (with CSRF double-check on state-changing HTTP methods)
    session_cookie = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if session_cookie:
        sess_digest = hash_secret_token(session_cookie)
        sess = (
            await db.execute(select(AuthSession).where(AuthSession.token_hash == sess_digest))
        ).scalar_one_or_none()
        now = datetime.now(timezone.utc)
        if sess is None or sess.revoked_at is not None or (_ensure_utc(sess.expires_at) or now) <= now:
            await _record_auth_failure(db, ip_addr, "invalid_or_expired_session")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session is invalid or expired.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            if not x_csrf_token or not constant_time_equal(
                hash_secret_token(x_csrf_token), sess.csrf_token_hash
            ):
                await _record_auth_failure(db, ip_addr, "csrf_validation_failed")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Missing or invalid CSRF token for session mutation.",
                )

        user = await db.get(OperatorUser, sess.user_id)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session user is inactive.",
            )

        ctx = AuthContext(
            actor=f"session:{user.username}",
            role=user.role,
            user_id=user.id,
            auth_method="session",
            is_global_admin=(user.role == UserRole.ADMIN.value),
        )
        request.state.actor = ctx.actor
        request.state.auth_ctx = ctx
        request.state.auth_session_id = sess.id
        return ctx.actor

    await _record_auth_failure(db, ip_addr, "missing_credentials")
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing API key.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_auth_context(request: Request) -> AuthContext:
    ctx = getattr(request.state, "auth_ctx", None)
    if isinstance(ctx, AuthContext):
        return ctx
    actor = getattr(request.state, "actor", "system")
    return AuthContext(actor=actor, role=UserRole.ADMIN.value, is_global_admin=True)


def require_role(*allowed_roles: str):
    """FastAPI dependency enforcing RBAC role membership."""
    normalized = {r.value if isinstance(r, UserRole) else str(r).lower() for r in allowed_roles}

    async def _guard(request: Request) -> AuthContext:
        ctx = get_auth_context(request)
        if ctx.is_global_admin or ctx.role.lower() in normalized:
            return ctx
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{ctx.role}' lacks permission for this action.",
        )

    return _guard


def ensure_resource_access(
    request: Request,
    owner_id: Optional[uuid.UUID],
    *,
    write: bool = False,
) -> None:
    """Enforce role & multi-tenant object ownership checks."""
    ctx = get_auth_context(request)
    if write and ctx.role == UserRole.VIEWER.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewer role is read-only.",
        )
    if ctx.is_global_admin or ctx.auth_method in ("env_api_key", "disabled"):
        return
    if owner_id is not None and ctx.user_id is not None and owner_id != ctx.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not own this resource.",
        )
