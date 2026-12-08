# CyberT Architecture & Threat Controls

## 1. Execution Modes

- **CLI Direct / Interactive Hub (`backend/app/cli.py`):** Runs locally via `./cybert` or `backend/scan.py` (supports `quick`, `standard`, `deep`, and `max` depth plans via `app.modules.resolve_depth_plan`). Initializes SQLite (`PRAGMA foreign_keys=ON`, WAL mode), idempotently reconciles legacy pre-Alembic SQLite columns on startup, validates inputs with `app/core/validators.py`, orchestrates modules with per-module engine provenance & fault isolation, and generates dark-first report bundles.
- **FastAPI Server (`backend/app/main.py`):** Provides versioned REST endpoints under `/api/v1` with security response headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, production `Strict-Transport-Security`), correlation `X-Request-ID`, and structured non-leaking JSON error envelopes.
- **Orchestration (`backend/app/services/scan_runner.py` & `backend/app/workers/scan_tasks.py`):** Shared async runner enforcing target verification & expiry, cooperative cancellation, concurrency semaphore, and per-module timeout/error isolation yielding accurate `completed`, `partially_completed`, `failed`, or `cancelled` statuses.
- **Auto-Activated Docker Max Orchestrator (`backend/app/services/docker_orchestrator.py` & `backend/scripts/docker_max_probe.py`):** Restricted strictly to `depth == "max"` (`quick`, `standard`, and `deep` never touch Docker). When `max` mode runs on bare host against non-loopback targets with Docker available, it automatically verifies/builds `cybert-loadtest:latest`, runs M6 sandbox + M4 40–200 req hammering inside an isolated `--read-only --cap-drop=ALL` `--rm` container, and forces `docker rm -f` teardown on completion.
- **Optional Containerized Practice & API Stack (`docker-compose.yml`):** Optional `cybert-api` + `--profile loadtest` disposable `ratelimit-sandbox` target (`RL_THRESHOLD=25/min`).

## 2. Database Model (`backend/app/models/`)

- `OperatorUser`, `ApiKeyRecord`, `AuthSession`, `TrustedSignerKey` (`auth.py`)
- `Target` (`target.py`) — statuses: `unverified`, `pending`, `verified`, `expired`, `revoked`; stores `verification_expires_at`, `crypto_verified`, `verification_evidence`, `owner_id`
- `Scan` (`scan.py`) — statuses: `queued`, `running`, `completed`, `partially_completed`, `failed`, `cancelled`; stores `module_results` JSON breakdown and `cancel_requested`
- `Finding`, `Evidence`, `AuditLog` (`finding.py`) — status triage history (`status_history`), `operator_notes`, secret-redacted evidence, immutable audit log with `ip_address` and outcome status
- `ScanSchedule` (`schedule.py`) — recurring cron definitions linked to verified targets

Migrations are managed via Alembic (`backend/alembic/`).

## 3. Defense-in-Depth Boundaries

1. **No Raw Egress:** `ScopeEnforcingClient` pins TCP connections to validated DNS resolutions; `recon.py` TLS checks and `ports.py` `nmap`/TCP probes connect strictly to pinned IPs; `git` and `nuclei` route traffic through `LoopbackEgressProxy`.
2. **Cryptographic Authorization vs Attestation:** Ed25519 `.cauth` verification proves cryptographic authorization matching domain/host allowlist and expiry. Arbitrary PDF/PNG/JPG uploads stay `pending` for review only.
3. **Subprocess & Archive Containment:** `run_isolated_subprocess` strips secrets from `env`, enforces POSIX resource limits, and kills process groups on timeout. `archive_safety.py` blocks zip-slip, symlinks, magic-byte spoofs, and compression bombs.
