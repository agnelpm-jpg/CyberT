# Security Policy

## Authorized Use Only

**CyberT** is designed strictly for authorized security assessments, internal AppSec engineering, and defensive verification against assets you own or hold explicit documented permission to test. Unauthorized scanning is prohibited.

---

## Core Security Architecture

1. **Authentication, Sessions & RBAC**
   - Protected `/api/v1/*` routes enforce either:
     - Database-backed SHA-256 hashed API keys (`cybert auth create-key` / `/api/v1/auth/api-keys`) with prefix indexing, rotation, revocation, and TTL expiration.
     - Operator password sessions (`bcrypt-sha256` hashed passwords in `operator_users`), `HttpOnly` + `SameSite=Lax` cookies (+ `Secure` in production), CSRF double-submit verification on state-changing routes, and per-IP/account failed-attempt lockout & rate limiting (`429`).
     - Constant-time verified environment `API_KEYS` (or fail-closed `503` if auth is enabled with no active keys).
   - Roles (`admin`, `operator`, `viewer`) enforce read/write scoping and per-owner object isolation (`owner_id`).

2. **Target Ownership Lifecycle & Cryptographic Signed Authorization**
   - Target states: `unverified` -> `pending` -> `verified` -> `expired` / `revoked`.
   - Cryptographic `signed_auth` requires an **Ed25519-signed `.json`/`.cauth` envelope** verified against a registered trusted public key (`TrustedSignerKey` / `TRUSTED_SIGNERS_DIR`), active expiry timestamp, and matching domain/host allowlist.
   - Legacy PDF/image uploads (`auth-doc`) validate file magic bytes and archive evidence ONLY under `pending` status — they never bypass ownership verification.
   - CLI verbal/engagement attestation (`operator_attestation`) is strictly separated from domain ownership proof, clearly stamped in audit logs & reports, and blocked when `STRICT_VERIFY=true` or `--strict-verify` (and never accepted over HTTP API).

3. **SSRF, DNS Rebinding & Subprocess Isolation**
   - All target HTTP traffic passes through `ScopeEnforcingClient` + `_PinnedNetworkBackend` (single DNS resolution -> validated public IP -> pinned TCP connect with hop-by-hop redirect validation and `trust_env=False`).
   - Direct socket/tool checks in `recon.py` (TLS) and `ports.py` (`nmap`/TCP/Redis) reuse the pinned validated IP.
   - Subprocesses (`git clone`, `nuclei`, `semgrep`, `gitleaks`, `osv-scanner`, `nmap`, `testssl.sh`) run via `run_isolated_subprocess` with stripped secrets in `env`, POSIX `resource.setrlimit` caps, and process-group termination on timeout.
   - External HTTP subprocesses (`git clone`, `nuclei`) route egress through `LoopbackEgressProxy` with `-c core.symlinks=false` and redirect restrictions.
   - Obfuscated decimal/hex/octal IPs, link-local, RFC-1918 (unless explicitly enabled), and cloud metadata endpoints (`169.254.169.254`, `fe80::/10`, `fd00:ec2::/32`, `metadata.google.internal`) are blocked.

4. **Upload & Archive Hardening**
   - Uploads stream in 64 KB chunks with strict size caps (`413`).
   - ZIP archives validate PKZIP magic bytes, entry counts, per-file size, total uncompressed size, compression ratio (anti-ZIP-bomb), path traversal (`..` / absolute paths), and reject symlinks/device nodes prior to extraction.

5. **Isolated Docker Stress Testing**
   - Heavy rate-limit bursts (`burst > 15`) are locked to containerized execution (`RATE_LIMIT_STRESS_DOCKER_ONLY=true`) via `docker compose --profile loadtest`.

---

## Reporting a Security Vulnerability

If you discover a security issue in CyberT itself:

1. **Do not** open a public issue containing exploit details against live systems.
2. Document reproduction steps, affected component/version, and minimal proof of concept cleanly.
3. Contact the repository maintainer privately via GitHub Security Advisories or private maintainer contact.
4. Allow reasonable remediation and coordinated disclosure before public writeups.
