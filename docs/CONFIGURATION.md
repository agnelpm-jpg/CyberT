# CyberT Configuration Reference

All settings are loaded via `app.core.config.Settings` (environment variables or `.env`).

| Variable | Default | Purpose |
|---|---|---|
| `APP_ENV` | `production` | `production` enables HSTS headers, non-wildcard CORS enforcement, and fail-closed startup secret checks |
| `CYBERT_HOME` | `~/.cybert` | Base directory for SQLite DB, `secret.key`, signer keys, and local evidence storage |
| `SECRET_KEY` | Auto-generated (64 hex chars) | HMAC key for target verification tokens; startup fails closed in `production` API if missing/weak |
| `API_AUTH_ENABLED` | `true` | Enforces API key or session cookie authentication on `/api/v1/*` routes |
| `API_KEYS` | `[]` | CSV list of bootstrap static keys (or manage hashed DB keys via `./cybert auth create-key`) |
| `CORS_ORIGINS` | `[]` | CSV list of allowed web origins (`"*"` rejected when `APP_ENV=production`) |
| `STRICT_VERIFY` | `false` | When `true`, blocks CLI `operator_attestation` and enforces DNS TXT / `.well-known` / Ed25519 `.cauth` |
| `ALLOW_INTERNAL_TARGETS` | `false` | Permits scanning `localhost` / RFC-1918 targets when explicitly enabled per-target (metadata IPs remain unconditionally blocked) |
| `TRUSTED_SIGNERS_DIR` | `<CYBERT_HOME>/trusted-signers` | Optional directory of trusted `*.pub` Ed25519 public keys |
| `RATE_LIMIT_STRESS_DOCKER_ONLY` | `true` | Locks burst hammering (`rate_limit_burst > 15`) strictly to Docker containers (`CYBERT_CONTAINER=1`) |
| `RATE_LIMIT_TEST_MAX_BURST` | `200` | Maximum allowed request burst inside isolated load tests |
| `MAX_UPLOAD_BYTES` | `26214400` (25 MB) | Hard streaming size cap for source `.zip` uploads |
| `MAX_AUTH_DOC_BYTES` | `10485760` (10 MB) | Streaming size cap for authorization artifact uploads |
| `MAX_ZIP_ENTRIES` / `MAX_ZIP_RATIO` | `2000` / `100` | Anti-ZIP-bomb thresholds |
| `MAX_CONCURRENT_SCANS` | `4` | Async scan execution concurrency limit |
| `MODULE_TIMEOUT_SECS` | `300` | Per-module timeout preventing hangs from discarding prior module findings |
| `SUBPROCESS_MEMORY_MB` / `SUBPROCESS_CPU_SECS` | `1024` / `120` | POSIX `RLIMIT` isolation caps for external scanner subprocesses |
| `CVE_ONLINE_ENRICHMENT` | `false` | Enables online EPSS / CISA KEV lookups via allowlist-pinned HTTPS client |
| `ZAP_ENABLED` / `ZAP_API_URL` | `false` / `http://localhost:8090` | Optional OWASP ZAP headless integration |
| `NUCLEI_ENABLED` | `true` | Enables Nuclei execution (proxied through loopback SSRF guard) when `nuclei` binary exists |
