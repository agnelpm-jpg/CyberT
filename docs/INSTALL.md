# CyberT Installation & Deployment Guide

## 1. Native Local CLI Installation (Recommended Default — Zero Docker Required)

```bash
# From the Cyber T directory:
python3 -m venv .venv
.venv/bin/python -m pip install -e backend
```

This installs the project and its declared runtime dependencies. To work on the project or run its tests, install the pinned development requirements instead:

```bash
.venv/bin/python -m pip install -r backend/requirements.txt

# Verify system health (also auto-initializes or upgrades ~/.cybert/cybert.db safely)
./cybert doctor
```

By default, state lives under `~/.cybert/` (or `$CYBERT_HOME`) with strict permissions (`0700` directory, `0600` SQLite DB and auto-generated 256-bit `secret.key`). Existing pre-Alembic SQLite databases are upgraded automatically on first CLI/API startup without losing saved targets, scans, or findings.

Note: Run `./cybert` from the repository directory in any shell. Bare `cybert` without `./` works after `source .venv/bin/activate`.

---

## 2. Optional Native Security Binaries

CyberT works out of the box using built-in Python fallbacks (no external Go/Rust tools required). Installing optional native tools enriches scan coverage when present in `PATH`:

- **Debian/Ubuntu APT packages**:
  ```bash
  sudo apt install -y nmap gitleaks testssl.sh git
  ```
- **Python SAST inside `.venv`** (not packaged in Debian APT):
  ```bash
  .venv/bin/pip install semgrep
  ```
- **Go / upstream release binaries** (optional — built-in DAST & CVE engines already active):
  - `nuclei` — `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`
  - `osv-scanner` — `go install github.com/google/osv-scanner/cmd/osv-scanner@latest`

---

## 3. Running the FastAPI Backend Directly

```bash
export APP_ENV=production
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export API_AUTH_ENABLED=true
export API_KEYS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

cd backend
../.venv/bin/alembic upgrade head
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

---

## 4. Seamless Docker Setup (API & Isolated Rate-Limit Stress Testing)

Docker is **not required** for regular scans. Use `docker compose` when running the API server containerized or executing high-burst rate-limit hammering tests inside a sandbox:

```bash
# Seamless load-test sandbox + API stack (zero .env required — auto-migrates DB & creates random 0600 bootstrap key)
docker compose --profile loadtest up --build

# Or run only the API service in background
docker compose up -d --build cybert-api
docker compose exec cybert-api cat /cybert_data/bootstrap.api_key
```
