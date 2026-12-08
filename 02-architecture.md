# 02 — Architecture (Reconciled v1.0)

## Stack
- **Language & CLI:** Python 3.13, Click (`./cybert`), interactive hub & scriptable subcommands
- **Backend API & Orchestration:** FastAPI (`app.main`), Celery task orchestration (`app.workers`), shared async `scan_runner` pipeline
- **Database & Migrations:** SQLAlchemy 2.0 (SQLite WAL by default for local CLI, PostgreSQL supported via `DATABASE_URL`) + Alembic migrations (`backend/alembic/`)
- **Security Core:** `ScopeEnforcingClient` (DNS-pinned `AnyIO` backend), `LoopbackEgressProxy` (for `git` and `nuclei`), Ed25519 signature verifier (`cryptography`), streaming ZIP bomb/symlink extractor, `run_isolated_subprocess` (`RLIMIT` + process-group teardown)
- **Storage:** Path-confined local object storage (`LOCAL_STORAGE_DIR`), optional S3-compatible bucket via `MINIO_ENABLED`
- **Containerization:** Seamless optional `docker-compose.yml` (`cybert-api` + `--profile loadtest` `ratelimit-sandbox` & `loadtest` runner) — zero Docker needed for day-to-day CLI scans

## Pipeline Flow
```
[CyberT CLI / Authenticated API]
         │
         ▼
  [Ownership & Scope Gate]  (unverified/pending/verified/expired/revoked + ScopeAllowlist)
         │
         ▼
   [scan_runner Orchestrator] ──► Module isolation + timeouts + cancellation -> completed / partially_completed / failed / cancelled
         │
         ├── M1 Recon       (Headers, cookies, CORS, pinned TLS, DNS, pinned RDAP)
         ├── M2 Ports/CVE   (Pinned nmap/TCP connect + local/scope-pinned NVD lookup)
         ├── M3 Crawl/DAST  (ScopeEnforcingClient crawler + optional proxied Nuclei / ZAP)
         ├── M4 API Test    (Importer, safe repeater, fuzzer, entropy, IDOR, Docker rate-limit stress)
         ├── M5 Code/SCA    (Isolated Semgrep/Gitleaks/OSV + symlink-safe builtin fallbacks + live JS FP)
         └── M6 Sandbox     (DOM/redirect inspector + HAR archival + guaranteed teardown)
         │
         ▼
  [Dedup -> Enrich -> M7 Contextual Risk -> M8 Compliance -> Dark HTML / PDF / SARIF / JSON]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full component and security boundary details.
