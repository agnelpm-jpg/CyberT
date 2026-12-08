# CyberT — Every Website Has Secrets. We're Here for the Tea.

**CyberT** is a CLI-primary security assessment platform built on a hardened Python/FastAPI core with SQLite + Alembic persistence, DNS-rebinding & SSRF protection, Ed25519 cryptographic ownership verification, contextual risk scoring, OWASP/ASVS/NIST mapping, and dark-first reporting (HTML, PDF, SARIF v2.1.0, JSON).

**Project status:** This source tree declares version 1.0.0, and the CLI/API are covered by automated tests. Optional scanner integrations and the resulting coverage depend on the tools installed in your environment. Security controls described here are design goals backed by tests, not an independent security audit or a guarantee of safety. Review findings before acting on them, and only scan assets you own or are explicitly authorized to assess.

---

## 1. CLI vs Docker — Plain-English Overview

- **Do you need Docker for `quick`, `standard`, or `deep` scans?** **No.** All three run 100% locally on Linux using SQLite (`~/.cybert/cybert.db`) and never touch Docker.
- **When does Docker activate?** **Automatically in `max` mode (`--depth max`), and ONLY in `max` mode.** When you scan a target in `max` mode, CyberT automatically verifies/builds `cybert-loadtest:latest`, spins up a throwaway hardened (`--read-only --cap-drop=ALL`) container for M6 DOM sandbox detonation + M4 high-burst rate-limit stress testing (default `40` requests/burst, up to `200`), captures results, and tears down the container automatically (`docker rm -f`).
- **Why does `cybert` sometimes say `command not found` while `./cybert` works?** `./cybert` works from the repo directory in any terminal (no `venv` activation needed). Plain `cybert` without `./` only works after running `source .venv/bin/activate`.
- **What else is in `docker-compose.yml`?** Two optional manual services: `cybert-api` (containerized HTTP REST backend on `127.0.0.1:8000`) and `ratelimit-sandbox` (disposable local practice server under `--profile loadtest` that triggers `HTTP 429` after `25` reqs/min).

---

## 2. How to Run Maximum Mode (`--depth max`)

**Maximum Mode (`max`)** runs every CyberT web/network engine in one command:

| Depth | Mode | Docker Used? | Modules Run | What It Checks |
| :--- | :--- | :--- | :--- | :--- |
| `quick` | Passive | **Never** | `recon` | HTTP security headers, cookies, CORS, redirect chain, pinned TLS/SSL (`testssl`/Python SSL), DNS/SPF/DMARC/takeover |
| `standard` | Passive | **Never** | `recon`, `ports`, `dast`, `code` | Everything in `quick` + RDAP WHOIS, `nmap`/TCP port & CVE scan, passive web crawl (40 pages), safe exposure paths (`/.git/HEAD`, `/.env`, `/phpinfo.php`, `/swagger.json`, `/openapi.json`), live JS CVEs + missing SRI + inline secrets |
| `deep` | Active | **Never** | `recon`, `ports`, `dast`, `code` | Everything in `standard` + 80-page crawl, active GET & POST differential XSS / SQLi error / LFI probes, HTTP `TRACE` XST check, full `nuclei` templates (if installed) |
| **`max`** | **Active** | **Auto-Activated** | **`recon`, `ports`, `dast`, `code`, `sandbox`, `api_test`** | **Maximum All-Engine Suite:** everything in `deep` (120-page crawl) **plus** isolated throwaway Docker execution of M6 DOM/HAR sandbox **and** M4 API boundary fuzzing + 40-req (up to 200) rate-limit hammering |

### Option A — Interactive Menu
```bash
./cybert
# Pick [1] Website Security Scan -> enter URL -> select depth: max -> confirm authorization
```

### Option B — One-Line CLI (Maximum Mode — Auto-Activates Docker)
```bash
./cybert scan https://example.com \
  --depth max \
  --name example-max-audit \
  --authorized \
  --auth-note "Client approval on call"
```

Pass `--rate-limit-burst 60` (up to `200`) right with `--depth max` to stress-test rate limiting inside the auto-launched container:
```bash
./cybert scan https://example.com --depth max --rate-limit-burst 60 --name example-max --authorized
```

After every scan completes, CyberT prints:
1. **Module Execution & Engine Provenance** (exact engine used per module: e.g., `nmap (native)`, `crawler`, `inprocess-dom`, `fuzzer+rate-limit`, duration, and raw hit counts) so you know what ran.
2. **Findings Table (`VERIFIED` vs `REVIEW`)** showing proof status and risk scores (`0–10`).
3. **Full Reports Folder** (`reports/<name>/report.html`, `report.pdf`, `report.sarif.json`, `findings.json`).

Check local setup and available engines anytime with:
```bash
./cybert doctor
```

---

## 3. Core CLI Commands

| Command | Purpose |
| :--- | :--- |
| `./cybert` | Launch interactive operator hub (`[1]`–`[9]`) |
| `./cybert scan <url>` | Run web scan (`--depth quick\|standard\|deep\|max`, `--name`, `--authorized`, `--strict-verify`, `--fail-on`) |
| `./cybert targets ...` | Manage targets (`add`, `list`, `show`, `verify`, `auth-doc`, `authorize`, `revoke`, `delete`) |
| `./cybert signers ...` | Generate, register & revoke Ed25519 keys (`generate`, `add`, `list`, `revoke`, `sign-auth`) for `.cauth` authorization |
| `./cybert auth ...` | Manage DB-backed hashed API keys (`create-key`, `list-keys`, `revoke-key`) & users (`create-user`) |
| `./cybert scans ...` | Inspect scans (`list`, `show`, `retest`, `diff`, `export --format html\|pdf\|sarif\|json`) |
| `./cybert findings ...` | Triage findings (`list`, `show`, `status <id> open\|acknowledged\|accepted\|fixed\|false_positive`) |
| `./cybert code-scan ...` | Scan local folders (`dir`), `.zip` archives (`zip`), or public git repos (`git` via loopback SSRF proxy) |
| `./cybert api-test ...` | Import OpenAPI/Postman/HAR specs (`import`), safely replay requests (`repeat`), run M4 API tests (`run`) |
| `./cybert schedules ...` | Manage cron schedules (`list`, `add`, `pause`, `resume`, `delete`, `run-due`) |
| `./cybert audit` | View immutable audit trail (`auth.*`, `target.*`, `scan.*`, `finding.*`) |
| `./cybert doctor` | Verify DB readiness, `SECRET_KEY`, Docker state, and installed binaries (`nmap`, `git`, etc.) |

---

## 4. Docker Heavy Hammering & Rate-Limit Sandbox (`--profile loadtest`)

Use Docker **only** when you want to burst **`> 15` requests** (up to `200`) to measure exact rate-limit thresholds (`HTTP 429`), or practice against the included `ratelimit-sandbox` container (`RL_THRESHOLD=25/min`):

```bash
# 1. Start the isolated target sandbox + API stack (zero .env setup needed)
docker compose --profile loadtest up -d --build

# 2A. Practice hammering the built-in disposable sandbox (triggers 429 at request #26)
docker compose --profile loadtest run --rm loadtest \
  python -m app.cli targets add "RL Sandbox" ratelimit-sandbox --ports 8080 --allow-internal
docker compose --profile loadtest run --rm loadtest \
  python -m app.cli api-test run <target-id> http://ratelimit-sandbox:8080 \
  --rate-limit-url http://ratelimit-sandbox:8080 --rate-limit-burst 60 --authorized --allow-internal

# 2B. Or run Maximum Mode with a 60-request rate-limit stress test against an authorized site
docker compose --profile loadtest run --rm loadtest \
  python -m app.cli scan https://example.com --depth max --rate-limit-burst 60 \
  --name example-loadtest --authorized --auth-note "Authorized load test"

# 3. Tear down containers cleanly
docker compose --profile loadtest down
```

---

## 5. Documentation Index

- [docs/USAGE.md](docs/USAGE.md) — Step-by-step CLI & CI/CD workflows (including `max` mode)
- [docs/INSTALL.md](docs/INSTALL.md) — Local setup, optional Debian/Python/Go scanners, Docker details
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — Environment variables, strict verification & rate-limit settings
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — CLI + FastAPI + worker + DB + security boundary architecture
- [docs/API.md](docs/API.md) — Authenticated REST endpoints (`/api/v1`) & structured error envelopes
- [SECURITY.md](SECURITY.md) — Cryptographic authorization, SSRF/DNS pinning & vulnerability disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup & test verification requirements

---

## License

MIT — see [LICENSE](LICENSE).
# CyberT
