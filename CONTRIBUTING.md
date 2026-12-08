# Contributing to CyberT

Thank you for contributing to **CyberT** (*Every Website Has Secrets. We're Here for the Tea.*).

---

## Local Development Setup

```bash
cd "Cyber T"
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
cd backend
alembic upgrade head
```

Run the CLI directly from the repository root:

```bash
./cybert doctor
./cybert --help
```

---

## Running Tests & Quality Checks

All changes MUST keep security guardrails intact and pass the full backend test suite cleanly:

```bash
cd backend
../.venv/bin/pytest -v
```

GitHub Actions runs the backend tests on Python 3.11–3.13 for pushes and pull requests. A separate CI job validates the Compose configuration and builds the backend Docker image. There is no automatic CD deployment because the project does not define a hosting target; add a release or deployment workflow when one is selected.

Verify Alembic migrations on a clean SQLite database:

```bash
DATABASE_URL="sqlite+aiosqlite:////tmp/cybert_mig_check.db" ../.venv/bin/alembic upgrade head
rm -f /tmp/cybert_mig_check.db
```

Validate optional Docker Compose syntax:

```bash
docker compose config -q
```

---

## Coding & Security Rules

1. **Never bypass `ScopeEnforcingClient` or `enforce_scope()`** in scanner modules — all network egress must prevent SSRF and DNS rebinding.
2. **Never invoke `shell=True`** in subprocess calls — route through `app.core.process_runner.run_isolated_subprocess` (and `LoopbackEgressProxy` for external network binaries).
3. **Never add unauthenticated endpoints** or auto-verify targets without cryptographic proof (`dns_txt`, `file_token`, or Ed25519 `.cauth`).
4. **Enforce strict schemas**: derive all API request models from `StrictRequestModel` (`extra="forbid"`) using `app.core.validators`.
5. **Preserve secrets hygiene**: mask captured tokens via `redact_secrets()` before persisting findings or evidence; never commit `.env`, databases, or private keys.
6. **Tests must not weaken controls** — write integration tests for both valid paths and rejection paths (`400`/`401`/`403`/`413`/`422`/`429`).
