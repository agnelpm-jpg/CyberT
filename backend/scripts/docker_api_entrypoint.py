"""
Docker API entrypoint for CyberT.

Applies pending Alembic database migrations cleanly, ensures a cryptographically
random bootstrap API key exists under <CYBERT_HOME>/bootstrap.api_key (0600)
when API_KEYS is unset in container deployments, and starts Uvicorn without
printing plaintext secrets to stdout.
"""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path


def ensure_bootstrap_api_key(cybert_home: Path, existing_api_keys: str = "") -> str:
    """Return explicit API_KEYS or persist a 256-bit random key in bootstrap.api_key."""
    cleaned = existing_api_keys.strip()
    if cleaned:
        return cleaned

    cybert_home.mkdir(parents=True, exist_ok=True)
    key_file = cybert_home / "bootstrap.api_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 24:
            return stored

    token = f"cybert_{secrets.token_urlsafe(32)}"
    fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return token


def main() -> None:
    app_root = Path(__file__).resolve().parents[1]
    cybert_home = Path(os.environ.get("CYBERT_HOME", "/cybert_data"))

    # Apply SQLite/PostgreSQL schema migrations before launching FastAPI.
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(app_root / "alembic.ini"), "upgrade", "head"],
        cwd=str(app_root),
        check=False,
    )
    if res.returncode != 0:
        sys.exit(res.returncode)

    env_keys = os.environ.get("API_KEYS", "")
    if not env_keys.strip():
        os.environ["API_KEYS"] = ensure_bootstrap_api_key(cybert_home, env_keys)
        print(
            f"CyberT bootstrap API key active at {cybert_home / 'bootstrap.api_key'} "
            "(read with: docker compose exec cybert-api cat /cybert_data/bootstrap.api_key)",
            flush=True,
        )

    host = os.environ.get("UVICORN_HOST", "0.0.0.0")
    port = os.environ.get("UVICORN_PORT", "8000")
    os.execvp(
        sys.executable,
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", host, "--port", port],
    )


if __name__ == "__main__":
    main()
