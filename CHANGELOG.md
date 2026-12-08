# Changelog

All notable changes to **CyberT** will be documented in this file.

## [1.0.0] - 2026-12-02

### Security Hardening
- Replaced plaintext static API key comparison with SHA-256 hashed DB-backed API keys (`ApiKeyRecord` with rotation, expiration, and revocation), `bcrypt-sha256` operator accounts (`OperatorUser`), `HttpOnly` cookie sessions (`AuthSession`) with CSRF validation, per-IP/account failed-attempt rate limiting (`429`), and RBAC/per-owner access isolation.
- Closed arbitrary `signed_auth` file upload bypass: verification via `auth-doc` now requires an Ed25519-signed `.json`/`.cauth` envelope verified against registered trusted signer keys (`TrustedSignerKey` / `cybert signers`), domain scope, and expiry; PDF/image uploads validate magic bytes and remain `pending` evidence only.
- Implemented full target lifecycle (`unverified`, `pending`, `verified`, `expired`, `revoked`), expiration enforcement in scan/schedule orchestration, target revocation (`targets revoke`), and clear separation of non-strict CLI `operator_attestation`.
- Eliminated remaining DNS rebinding & subprocess SSRF vectors across `recon.py` (TLS socket pinning + RDAP `ScopeEnforcingClient`), `ports.py` (IP-pinned nmap/TCP/Redis checks), `dast.py` (`LoopbackEgressProxy` for `nuclei`), `code_scans.py` (`LoopbackEgressProxy` + `core.symlinks=false` for `git clone`), and `cve_lookup.py` / `cve_enrichment.py`.
- Added streaming upload size caps (`413`), ZIP bomb detection (entry count, uncompressed size, compression ratio), ZIP symlink/device blocking, and path-confined `StorageService` resolution (`StoragePathError`).
- Added sanitized env + POSIX `rlimit` isolation (`run_isolated_subprocess`) and fast API security headers (`CSP`, `XFO`, `XCTO`, `Referrer-Policy`, `Permissions-Policy`, prod `HSTS`) with structured non-leaking JSON error envelopes (`request_id`).
- Enforced Docker container containment for high-volume rate-limit burst testing (`RATE_LIMIT_STRESS_DOCKER_ONLY=true`).

### Validation, Reliability & Migrations
- Unified strict API/CLI validators (`StrictRequestModel` with `extra="forbid"`, `StrictStr`/`StrictBool`/`StrictInt`, allowlisted enums, obfuscated IP rejection, strict cron bounds, null/placeholder guards).
- Added real Alembic migrations (`alembic.ini`, `alembic/env.py`, `0001_initial_schema`, `0002_hardening_auth_and_lifecycle`) and SQLite WAL + `PRAGMA foreign_keys=ON`.
- Extracted shared `scan_runner` orchestration with concurrency limits, cooperative cancellation, and module-level exception/timeout isolation producing `partially_completed` scans instead of discarding earlier findings.

### CLI UX, Reporting & Optional Docker Stack
- Refreshed dark/emerald CyberT terminal branding (*Every Website Has Secrets. We're Here for the Tea.*), interactive Workspace Telemetry summary, `signers` and `auth` CLI command groups, and dark-first HTML client reports displaying scan status, module breakdown, and attestation provenance.
- Replaced broken container definitions with a seamless non-root `backend/Dockerfile` and profiled `docker-compose.yml` including isolated `loadtest` + `ratelimit-sandbox` containers.
