# CyberT REST API Reference (`/api/v1`)

All endpoints except `/health` and `/api/v1/auth/login` require either:
- `X-API-Key: <key>` or `Authorization: Bearer <key>`
- Authenticated `HttpOnly` cookie session (`cybert_session`) + `X-CSRF-Token` header on state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`).

All errors return a structured envelope:
```json
{
  "detail": "Human-readable error",
  "error": {
    "code": "validation_error",
    "message": "Human-readable error",
    "details": [...],
    "request_id": "a1b2c3d4e5f6"
  }
}
```

## Authentication & Key Management (`/api/v1/auth`)
- `POST /api/v1/auth/login` — Authenticate username/password (lockout + rate limiting enabled), sets cookie & returns CSRF token
- `POST /api/v1/auth/logout` / `POST /api/v1/auth/refresh` / `GET /api/v1/auth/me`
- `POST /api/v1/auth/users` — Admin: create operator/viewer account
- `POST /api/v1/auth/api-keys`, `GET /api/v1/auth/api-keys`, `POST /api/v1/auth/api-keys/{id}/rotate`, `DELETE /api/v1/auth/api-keys/{id}`
- `POST /api/v1/auth/signers`, `GET /api/v1/auth/signers`, `DELETE /api/v1/auth/signers/{id}` — Manage & revoke trusted Ed25519 signing keys
- `GET /api/v1/auth/system-health` — Authenticated readiness & tool availability check

## Targets (`/api/v1/targets`)
- `POST /api/v1/targets` — Register target (`unverified`)
- `GET /api/v1/targets`, `GET /api/v1/targets/{id}`, `DELETE /api/v1/targets/{id}`
- `POST /api/v1/targets/{id}/verify` — Run live `dns_txt` or `file_token` check, or validate `signed_auth`
- `POST /api/v1/targets/{id}/auth-doc` — Upload Ed25519 signed `.cauth`/`.json` (verifies target) or review-only PDF/image evidence (`pending`)
- `POST /api/v1/targets/{id}/revoke` — Revoke verification immediately

## Scans, Quick-Scan, Reports & Findings
- `POST /api/v1/scans`, `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `DELETE /api/v1/scans/{id}` (cancel)
- `GET /api/v1/scans/{id}/report`, `/report.pdf`, `/export/sarif`, `/export/json`, `/diff`, `POST /scans/{id}/retest`
- `POST /api/v1/quick-scan` — Authenticated, explicit `authorized=true`, verified target execution (`depth`: `quick|standard|deep|max`)
- `GET /api/v1/findings`, `GET /api/v1/findings/{id}`, `/evidence`, `/remediation`, `PATCH /api/v1/findings/{id}/status`

## Code Scans, API Tests, Schedules & Audit
- `POST /api/v1/code-scans/zip` (streaming/bomb-safe ZIP), `POST /api/v1/code-scans/git` (loopback-proxied SSRF-safe git clone)
- `POST /api/v1/api-tests/import`, `POST /api/v1/api-tests/repeat`, `POST /api/v1/api-tests/run` (heavy `rate_limit_burst > 15` gated to Docker)
- `POST/GET/PATCH/DELETE /api/v1/schedules`, `GET /api/v1/audit`
