# CyberT CLI Usage & CI/CD Guide

> *Every Website Has Secrets. We're Here for the Tea.*

Always run `./cybert` from the repository root (or activate `.venv` first to run bare `cybert`).

---

## 1. Environment Check (`doctor`)

```bash
./cybert doctor
```

Verifies local SQLite DB initialization (and auto-upgrades older `~/.cybert/cybert.db` schemas safely), `SECRET_KEY` strength (`>=32` chars), `STRICT_VERIFY` / `ALLOW_INTERNAL_TARGETS` policy, Docker state, and available engines (`nmap`, `git`, `nuclei`, `semgrep`, `gitleaks`, `osv-scanner`, `testssl.sh`).

---

## 2. Running Scans — Quick, Standard, Deep & Maximum (`max`)

```bash
# Quick: M1 passive recon (headers, cookies, CORS, TLS, DNS)
./cybert scan https://example.com --depth quick --name example-quick --authorized

# Standard: Passive full (+ nmap/TCP ports & CVEs, passive crawl, /.env & /.git exposure, live JS/SRI)
./cybert scan https://example.com --depth standard --name example-std --authorized

# Deep: Active probes (+ GET/POST XSS, SQLi error, LFI, HTTP TRACE)
./cybert scan https://example.com --depth deep --name example-deep --authorized --fail-on high

# Maximum Mode: All 6 engines + AUTOMATIC Docker container for M6 sandbox & M4 high-burst load test (40 reqs default, up to 200)
./cybert scan https://example.com --depth max --name example-max --authorized --auth-note "Engagement approval"
./cybert scan https://example.com --depth max --rate-limit-burst 80 --name example-max-burst --authorized
```

Note: `quick`, `standard`, and `deep` run locally with zero Docker activation. Docker activates automatically ONLY in `max` mode (falling back cleanly if the Docker daemon is stopped or target is `localhost` without `--rate-limit-burst > 15`).

Every scan saves `report.html`, `report.pdf`, `report.sarif.json`, and `findings.json` to `reports/<name>/`, prints **Module Execution & Engine Provenance** (`nmap (native)` vs `python-tcp`, etc.), and labels findings as `VERIFIED` (direct proof) vs `REVIEW` (heuristic).

---

## 3. Target Verification Workflows (Strict vs Call Approval)

```bash
# Register a target explicitly (starts unverified)
./cybert targets add "My App" example.com --ports 80,443

# Option A: Client-call verbal attestation (allowed when STRICT_VERIFY=false)
./cybert targets authorize <target-id> --note "Client verbal approval on call"

# Option B: DNS TXT or /.well-known/cybert-verify.txt
./cybert targets verify <target-id> --method dns_txt

# Option C: Ed25519 Signed Authorization (.cauth envelope — accepted even with --strict-verify)
./cybert signers generate org-ca "Client CISO"
./cybert signers sign-auth org-ca ~/.cybert/signer-keys/org-ca.key example.com --target-id <target-id> --out client.cauth
./cybert targets auth-doc <target-id> ./client.cauth

# Option D: Archive signed PDF/PNG/JPG evidence for manual review (moves target to 'pending', never auto-verifies)
./cybert targets auth-doc <target-id> ./engagement_letter.pdf

# Revoke when an engagement finishes
./cybert targets revoke <target-id> --reason "Assessment completed"
```

---

## 4. Scans, Findings Triage & Exports

```bash
./cybert scans list
./cybert scans show <scan-id>
./cybert scans retest <scan-id> --authorized
./cybert scans diff <new-scan-id> --previous <old-scan-id>
./cybert scans export <scan-id> --format sarif --out ./ci-results.sarif

./cybert findings list --scan-id <scan-id> --severity high
./cybert findings show <finding-id>
./cybert findings status <finding-id> false_positive --reason "Mitigated at WAF"
```

---

## 5. Code Scans, Safe Replay & Docker-Isolated Rate-Limit Hammering

```bash
# Code & dependency scans
./cybert code-scan dir /path/to/repo --fail-on high
./cybert code-scan zip ./release.zip --json
./cybert code-scan git https://github.com/org/repo.git

# API spec import & SSRF-pinned request replay
./cybert api-test import ./openapi.json --base-url https://api.example.com --out ./endpoints.json
./cybert api-test repeat GET https://api.example.com/health
./cybert api-test run <verified-target-id> https://api.example.com --spec ./endpoints.json --authorized

# Heavy rate-limit hammering (burst > 15, up to 200) requires the Docker --profile loadtest container:
docker compose --profile loadtest up -d --build
docker compose --profile loadtest run --rm loadtest \
  python -m app.cli targets add "RL Sandbox" ratelimit-sandbox --ports 8080 --allow-internal
docker compose --profile loadtest run --rm loadtest \
  python -m app.cli api-test run <target-id> http://ratelimit-sandbox:8080 \
  --rate-limit-url http://ratelimit-sandbox:8080 --rate-limit-burst 60 --authorized --allow-internal
docker compose --profile loadtest down
```

---

## 6. Operator Accounts, API Keys & Schedules

```bash
./cybert auth create-user secops --role admin
./cybert auth create-key ci-pipeline --role operator --days 90

./cybert schedules add "Nightly Max Audit" <verified-target-id> "0 2 * * *" --depth max --authorized
./cybert schedules run-due
```
