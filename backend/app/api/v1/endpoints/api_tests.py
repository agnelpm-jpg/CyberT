"""
API & Business Logic testing endpoints (hardened strict schemas, Docker-only stress guardrails).
"""
from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import client_ip_from_request, ensure_resource_access, get_auth_context
from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist, ScopeViolation, SSRFBlocked, enforce_scope
from app.db.session import get_db
from app.models.finding import AuditLog, Finding, Severity
from app.models.scan import Scan, ScanMode, ScanStatus
from app.models.target import Target
from app.modules.api_test import ApiTestModule
from app.schemas.schemas import ApiTestRunRequest, ImportSpecRequest, RepeatRequest
from app.services.api_importer import import_api_spec
from app.services.dedup import deduplicate_raw_findings, redact_secrets
from app.services.normalizer import build_evidence, normalize_finding
from app.services.scan_runner import build_scope_from_target, enforce_target_ready_for_scan

router = APIRouter()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _public_scope_for_url(url: str) -> ScopeAllowlist:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Valid http:// or https:// URL required")
    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return ScopeAllowlist(
        allowed_hosts=[host],
        allowed_ips=[host] if _is_ip(host) else [],
        allowed_ports={80, 443, port},
        allow_internal=False,
    )


@router.post("/import")
async def import_spec(payload: ImportSpecRequest):
    """Parse OpenAPI, Postman, or HAR JSON into normalized endpoints."""
    try:
        specs = import_api_spec(payload.spec_text, base_url=payload.base_url)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse API spec: {exc}")
    return {
        "count": len(specs),
        "endpoints": [
            {
                "method": s.method,
                "url": s.url,
                "headers": s.headers,
                "query_params": s.query_params,
                "body": s.body,
                "source_format": s.source_format,
            }
            for s in specs
        ],
    }


@router.post("/repeat")
async def repeat_request(
    payload: RepeatRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Edit & replay a single HTTP request through ScopeEnforcingClient (blocks internal/SSRF)."""
    ensure_resource_access(request, get_auth_context(request).user_id, write=True)

    if payload.target_id is not None:
        target = await db.get(Target, payload.target_id)
        if not target:
            raise HTTPException(status_code=404, detail="Target not found")
        ensure_resource_access(request, target.owner_id, write=True)
        deny_reason = enforce_target_ready_for_scan(target)
        if deny_reason:
            await db.commit()
            raise HTTPException(status_code=403, detail=deny_reason)
        scope = build_scope_from_target(target)
    else:
        scope = _public_scope_for_url(payload.url)

    t0 = time.monotonic()
    try:
        async with ScopeEnforcingClient(scope, rate_limit_rps=5.0) as client:
            kwargs: Dict[str, Any] = {"headers": payload.headers, "params": payload.query_params}
            if payload.body is not None:
                if isinstance(payload.body, (dict, list)):
                    kwargs["json"] = payload.body
                else:
                    kwargs["content"] = str(payload.body)
            resp = await client.request(payload.method.value, payload.url, **kwargs)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=502, detail="Upstream request failed.")

    elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
    return {
        "status_code": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "headers": dict(resp.headers),
        "body_excerpt": redact_secrets((resp.text or "")[:2000]),
    }


@router.post("/run")
async def run_api_tests(
    payload: ApiTestRunRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Run M4 API & Business Logic tests against an existing verified Target."""
    ctx = get_auth_context(request)
    if not payload.active_confirmed:
        raise HTTPException(status_code=400, detail="active_confirmed=True is required to run active API tests.")

    if (
        payload.rate_limit_burst > 15
        and settings.RATE_LIMIT_STRESS_DOCKER_ONLY
        and not settings.in_docker
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                "High-volume rate-limit hammering (burst > 15) is restricted to "
                "CyberT Docker stress-test containers."
            ),
        )

    target = await db.get(Target, payload.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    ensure_resource_access(request, target.owner_id, write=True)

    deny_reason = enforce_target_ready_for_scan(target)
    if deny_reason:
        await db.commit()
        raise HTTPException(status_code=403, detail=deny_reason)

    scope = build_scope_from_target(target)
    try:
        enforce_scope(payload.target_url, scope)
        for ep in payload.endpoints:
            if ep.get("url"):
                enforce_scope(ep["url"], scope)
        if payload.rate_limit_url:
            enforce_scope(payload.rate_limit_url, scope)
        if payload.token_url:
            enforce_scope(payload.token_url, scope)
        for obj_url in (payload.authz_matrix or {}).get("object_urls", []) or []:
            enforce_scope(obj_url, scope)
    except (ScopeViolation, SSRFBlocked) as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    config = {
        "target_url": payload.target_url,
        "endpoints": payload.endpoints,
        "rate_limit_url": payload.rate_limit_url,
        "rate_limit_burst": payload.rate_limit_burst,
        "token_url": payload.token_url,
        "sample_tokens": payload.sample_tokens,
        "authz_matrix": payload.authz_matrix,
    }
    scan = Scan(
        target_id=target.id,
        owner_id=target.owner_id or ctx.user_id,
        mode=ScanMode.ACTIVE.value,
        modules=["api_test"],
        config=config,
        active_confirmed=True,
        status=ScanStatus.RUNNING.value,
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    await db.flush()

    mod = ApiTestModule()
    raw_findings = [f async for f in mod.run_async(payload.target_url, scope, "active", config)]

    persisted: List[Finding] = []
    for raw in deduplicate_raw_findings(raw_findings):
        f = normalize_finding(raw, scan, target)
        db.add(f)
        await db.flush()
        ev = build_evidence(raw, f.id)
        if ev is not None:
            db.add(ev)
        persisted.append(f)

    scan.status = ScanStatus.COMPLETED.value
    scan.completed_at = datetime.now(timezone.utc)
    scan.finding_count = len(persisted)
    scan.critical_count = sum(1 for f in persisted if f.severity_raw == Severity.CRITICAL.value)
    scan.high_count = sum(1 for f in persisted if f.severity_raw == Severity.HIGH.value)
    scan.module_results = {"api_test": {"status": "completed", "findings": len(raw_findings)}}

    db.add(AuditLog(
        scan_id=scan.id,
        target_id=target.id,
        action="api_test.completed",
        actor=ctx.actor,
        ip_address=client_ip_from_request(request),
        details={"url": payload.target_url, "findings": len(persisted), "burst": payload.rate_limit_burst},
    ))
    await db.commit()

    return {
        "scan_id": str(scan.id),
        "target_id": str(target.id),
        "status": scan.status,
        "finding_count": scan.finding_count,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
    }
