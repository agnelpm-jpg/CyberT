"""Application configuration via pydantic-settings (CLI-only production defaults)."""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import List, Union

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_INSECURE_SECRET_MARKERS = {
    "",
    "change_me",
    "change_me_in_production",
    "change_me_in_production_at_least_32_chars",
    "change_me_in_production_min_32_chars!!",
}


def _default_cybert_home() -> Path:
    if os.environ.get("CYBERT_HOME"):
        return Path(os.environ["CYBERT_HOME"])
    home = Path.home()
    if os.access(home, os.W_OK):
        return home / ".cybert"
    return Path.cwd() / ".cybert"


def load_or_create_secret_key(home_dir: Path | None = None) -> str:
    """
    Return SECRET_KEY from environment or persist a per-installation random
    256-bit hex key in <CYBERT_HOME>/secret.key with 0600 permissions.
    Falls back to an in-memory random key if the directory is read-only.
    """
    env_val = os.environ.get("SECRET_KEY", "").strip()
    if env_val:
        return env_val

    base = home_dir or _default_cybert_home()
    key_file = base / "secret.key"
    try:
        if key_file.exists():
            stored = key_file.read_text(encoding="utf-8").strip()
            if len(stored) >= 32:
                return stored
        base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        generated = secrets.token_hex(32)
        key_file.write_text(generated + "\n", encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated
    except OSError:
        return secrets.token_hex(32)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # App
    APP_ENV: str = "production"  # development | production
    CYBERT_HOME: str = str(_default_cybert_home())
    SECRET_KEY: str = ""
    API_DEBUG: bool = False
    LOG_LEVEL: str = "WARNING"
    CORS_ORIGINS: Union[List[str], str] = []

    # Optional API authentication (used if FastAPI app is mounted directly)
    API_AUTH_ENABLED: bool = True
    API_KEYS: Union[List[str], str] = []

    # Security policy
    ALLOW_INTERNAL_TARGETS: bool = False
    STRICT_VERIFY: bool = False

    # Authentication, sessions & signer trust store
    SESSION_TTL_HOURS: int = 12
    SESSION_COOKIE_NAME: str = "cybert_session"
    AUTH_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    AUTH_RATE_LIMIT_WINDOW_SECS: int = 300
    API_KEY_DEFAULT_TTL_DAYS: int = 90
    TRUSTED_SIGNERS_DIR: str = str(_default_cybert_home() / "trusted-signers")

    # Upload & archive safety caps
    MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024
    MAX_AUTH_DOC_BYTES: int = 10 * 1024 * 1024
    MAX_ZIP_ENTRIES: int = 2000
    MAX_ZIP_FILE_BYTES: int = 10 * 1024 * 1024
    MAX_ZIP_UNCOMPRESSED_BYTES: int = 100 * 1024 * 1024
    MAX_ZIP_RATIO: int = 100

    # Local SQLite persistence & artifact paths
    DATABASE_URL: str = f"sqlite+aiosqlite:///{_default_cybert_home() / 'cybert.db'}"
    LOCAL_STORAGE_DIR: str = str(_default_cybert_home() / "storage")
    REPORTS_DIR: str = "./reports"

    # Optional integrations (disabled by default in CLI-only mode)
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    CELERY_ENABLED: bool = False
    MINIO_ENDPOINT: str = ""
    MINIO_ROOT_USER: str = ""
    MINIO_ROOT_PASSWORD: str = ""
    MINIO_BUCKET: str = "cybert-evidence"
    MINIO_USE_SSL: bool = False
    MINIO_ENABLED: bool = False

    # Scan limits & isolation
    DEFAULT_RATE_LIMIT_RPS: float = 5.0
    MAX_SCAN_DURATION_SECS: int = 3600
    MODULE_TIMEOUT_SECS: int = 300
    MAX_CONCURRENT_SCANS: int = 4
    SUBPROCESS_MEMORY_MB: int = 1024
    SUBPROCESS_CPU_SECS: int = 120
    OWNERSHIP_VERIFY_TIMEOUT_SECS: int = 30

    # Heavy request hammering / rate-limit stress testing MUST run inside Docker when enforced
    RATE_LIMIT_STRESS_DOCKER_ONLY: bool = True
    RATE_LIMIT_TEST_MAX_BURST: int = 200
    CYBERT_CONTAINER: bool = False

    @property
    def in_docker(self) -> bool:
        return bool(self.CYBERT_CONTAINER or os.path.exists("/.dockerenv"))

    # DAST engines (native nuclei binary if installed; ZAP disabled unless explicitly configured)
    ZAP_API_URL: str = "http://localhost:8090"
    ZAP_API_KEY: str = ""
    ZAP_ENABLED: bool = False
    NUCLEI_ENABLED: bool = True

    # CVE enrichment
    CVE_ONLINE_ENRICHMENT: bool = False

    # Sandbox (M6 — runs isolated in-process engine with DNS pinning & temp cleanup)
    SANDBOX_IMAGE: str = "cybert-sandbox:latest"
    SANDBOX_EGRESS_PROXY: str = "http://egress-proxy:3128"
    SANDBOX_NETWORK: str = "cybert_sandbox_isolated"
    SANDBOX_TIMEOUT_SECS: int = 30
    SANDBOX_DOCKER_ENABLED: bool = False

    def model_post_init(self, __context) -> None:
        if not self.SECRET_KEY:
            self.SECRET_KEY = load_or_create_secret_key(Path(self.CYBERT_HOME))

    @field_validator("CORS_ORIGINS", "API_KEYS", mode="before")
    @classmethod
    def parse_csv_list(cls, v):
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    def validate_runtime_security(self) -> None:
        """Fail closed if deployed in production with weak/missing secrets or unsafe CORS."""
        if self.APP_ENV.lower() == "production":
            sk = (self.SECRET_KEY or "").strip().lower()
            if len(self.SECRET_KEY or "") < 32 or sk in _INSECURE_SECRET_MARKERS or "change_me" in sk:
                raise RuntimeError(
                    "Insecure or missing SECRET_KEY in production mode. "
                    "Set a strong random SECRET_KEY (>=32 chars)."
                )
            if self.API_AUTH_ENABLED and not self.API_KEYS:
                raise RuntimeError(
                    "API_AUTH_ENABLED=true requires at least one entry in API_KEYS."
                )
            origins = list(self.CORS_ORIGINS or [])
            if "*" in origins:
                raise RuntimeError(
                    "Wildcard CORS origin '*' is forbidden in production mode."
                )


settings = Settings()
