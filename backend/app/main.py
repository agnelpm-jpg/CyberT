"""
CyberT — FastAPI application entry point (production-hardened).

Enforces:
  - Security response headers (CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy, HSTS in prod)
  - Structured non-leaking JSON error envelope with request correlation ID
  - Validated CORS origins (no wildcard credentials)
  - Runtime fail-closed security configuration check on startup
"""
from __future__ import annotations

import re
import uuid
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.v1 import router as api_v1_router
from app.core.config import settings
from app.core.validators import ValidationError
from app.db.session import init_db

logger = structlog.get_logger(__name__)

_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")


def _request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if rid:
        return str(rid)
    hdr = request.headers.get("X-Request-ID", "").strip()
    if hdr and _REQ_ID_RE.match(hdr):
        return hdr
    return uuid.uuid4().hex[:16]


def _error_response(
    *,
    request: Request,
    status_code: int,
    code: str,
    message: str,
    details=None,
    headers=None,
) -> JSONResponse:
    rid = _request_id(request)
    body = {
        "detail": message,
        "error": {
            "code": code,
            "message": message,
            "details": details,
            "request_id": rid,
        },
    }
    resp_headers = dict(headers or {})
    resp_headers["X-Request-ID"] = rid
    return JSONResponse(status_code=status_code, content=body, headers=resp_headers)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("starting_up", service="cybert-api", env=settings.APP_ENV)
    settings.validate_runtime_security()
    await init_db()
    yield
    logger.info("shutting_down", service="cybert-api")


app = FastAPI(
    title="CyberT Security Assessment Platform",
    version="1.0.0",
    description="Every Website Has Secrets. We're Here for the Tea. — Hardened CLI & API security assessment engine.",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.API_DEBUG else None,
    redoc_url="/api/redoc" if settings.API_DEBUG else None,
)


@app.middleware("http")
async def security_headers_and_request_id(request: Request, call_next):
    rid = _request_id(request)
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    if settings.APP_ENV.lower() == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


_cors_origins = [o for o in (settings.CORS_ORIGINS or []) if o and o != "*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=bool(_cors_origins),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-CSRF-Token", "X-Request-ID"],
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    code_map = {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        409: "conflict",
        413: "payload_too_large",
        422: "validation_error",
        429: "rate_limited",
        502: "bad_gateway",
        503: "service_unavailable",
    }
    return _error_response(
        request=request,
        status_code=exc.status_code,
        code=code_map.get(exc.status_code, "http_error"),
        message=str(exc.detail),
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(RequestValidationError)
async def request_validation_handler(request: Request, exc: RequestValidationError):
    safe_errors = [
        {
            "loc": list(err.get("loc", [])),
            "msg": str(err.get("msg", "Invalid input")),
            "type": str(err.get("type", "value_error")),
        }
        for err in exc.errors()
    ]
    return _error_response(
        request=request,
        status_code=422,
        code="validation_error",
        message=safe_errors[0]["msg"] if safe_errors else "Validation error.",
        details=safe_errors,
    )


@app.exception_handler(ValidationError)
async def domain_validation_handler(request: Request, exc: ValidationError):
    return _error_response(
        request=request,
        status_code=400,
        code="validation_error",
        message=str(exc),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    rid = _request_id(request)
    logger.exception(
        "unhandled_api_exception",
        request_id=rid,
        path=str(request.url.path),
        error=str(exc),
    )
    return _error_response(
        request=request,
        status_code=500,
        code="internal_error",
        message="An unexpected internal error occurred. Reference request_id in logs.",
    )


app.include_router(api_v1_router, prefix="/api/v1")


@app.get("/health")
async def health_check():
    return {"status": "ok", "version": "1.0.0"}
