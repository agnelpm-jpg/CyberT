"""API v1 router — aggregates public login route and protected v1 endpoints."""
from fastapi import APIRouter, Depends

from app.api.v1.endpoints import (
    api_tests,
    audit,
    auth as auth_ep,
    code_scans,
    findings,
    quick_scan,
    scans,
    schedules,
    targets,
)
from app.core.auth import require_api_key

router = APIRouter()
router.include_router(auth_ep.public_router, prefix="/auth", tags=["auth"])

protected = APIRouter(dependencies=[Depends(require_api_key)])
protected.include_router(auth_ep.protected_router, prefix="/auth", tags=["auth"])
protected.include_router(targets.router, prefix="/targets", tags=["targets"])
protected.include_router(scans.router, prefix="/scans", tags=["scans"])
protected.include_router(findings.router, prefix="/findings", tags=["findings"])
protected.include_router(audit.router, prefix="/audit", tags=["audit"])
protected.include_router(quick_scan.router, prefix="/quick-scan", tags=["quick-scan"])
protected.include_router(code_scans.router, prefix="/code-scans", tags=["code-scans"])
protected.include_router(api_tests.router, prefix="/api-tests", tags=["api-tests"])
protected.include_router(schedules.router, prefix="/schedules", tags=["schedules"])

router.include_router(protected)
