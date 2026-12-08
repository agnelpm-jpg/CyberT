"""
Object storage service — MinIO / S3 with path-confined local-disk fallback.

Stores signed authorization documents, HTML/PDF reports, HAR/PCAP/screenshots.
Resolves LOCAL_STORAGE_DIR dynamically per call so test overrides and runtime
reconfiguration stay isolated and path-traversal is blocked on every key/ref.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Optional

import structlog

from app.core.config import settings

logger = structlog.get_logger(__name__)


class StoragePathError(ValueError):
    """Raised when an object storage key or reference attempts path traversal."""


class StorageService:
    """S3/MinIO client with transparent, path-confined local-disk fallback."""

    def __init__(self) -> None:
        self._client = None

    @staticmethod
    def _local_root() -> Path:
        return Path(settings.LOCAL_STORAGE_DIR).resolve()

    @staticmethod
    def _sanitize_key(key: str) -> PurePosixPath:
        if not key or "\x00" in key or "\\" in key:
            raise StoragePathError("Invalid storage key.")
        if key.startswith("/") or (len(key) >= 2 and key[1] == ":"):
            raise StoragePathError("Storage key must be relative.")
        posix = PurePosixPath(key)
        for part in posix.parts:
            if part in ("", ".", ".."):
                raise StoragePathError("Path traversal segments are forbidden in storage keys.")
        return posix

    def _safe_local_dest(self, key: str) -> Path:
        root = self._local_root()
        rel = self._sanitize_key(key)
        dest = (root / Path(*rel.parts)).resolve()
        if not dest.is_relative_to(root):
            raise StoragePathError("Resolved storage path escapes configured root directory.")
        return dest

    def _get_s3_client(self):
        if self._client is not None:
            return self._client
        try:
            import boto3
            from botocore.client import Config

            scheme = "https" if settings.MINIO_USE_SSL else "http"
            self._client = boto3.client(
                "s3",
                endpoint_url=f"{scheme}://{settings.MINIO_ENDPOINT}",
                aws_access_key_id=settings.MINIO_ROOT_USER,
                aws_secret_access_key=settings.MINIO_ROOT_PASSWORD,
                config=Config(signature_version="s3v4", connect_timeout=2, retries={"max_attempts": 1}),
                region_name="us-east-1",
            )
            return self._client
        except Exception as exc:
            logger.debug("s3_client_init_failed", error=str(exc))
            return None

    def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        """Upload bytes to MinIO, falling back to path-confined local disk."""
        clean_key = self._sanitize_key(key).as_posix()
        if settings.MINIO_ENABLED:
            client = self._get_s3_client()
            if client is not None:
                try:
                    self._ensure_bucket(client, settings.MINIO_BUCKET)
                    client.put_object(
                        Bucket=settings.MINIO_BUCKET,
                        Key=clean_key,
                        Body=data,
                        ContentType=content_type,
                    )
                    return f"s3://{settings.MINIO_BUCKET}/{clean_key}"
                except Exception as exc:
                    logger.warning("minio_upload_fallback_local", key=clean_key, error=str(exc))

        dest = self._safe_local_dest(clean_key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        return str(dest)

    def get_bytes(self, storage_ref: str) -> Optional[bytes]:
        """Retrieve bytes from MinIO or local fallback path (enforcing local root confinement)."""
        if storage_ref.startswith("s3://"):
            _, rest = storage_ref.split("s3://", 1)
            bucket, key = rest.split("/", 1)
            clean_key = self._sanitize_key(key).as_posix()
            client = self._get_s3_client()
            if client is not None:
                obj = client.get_object(Bucket=bucket, Key=clean_key)
                return obj["Body"].read()
            return None

        root = self._local_root()
        path = Path(storage_ref).resolve()
        if not path.is_relative_to(root):
            raise StoragePathError("Storage reference escapes local storage directory.")
        if path.exists() and path.is_file() and not path.is_symlink():
            return path.read_bytes()
        return None

    @staticmethod
    def _ensure_bucket(client, bucket: str) -> None:
        try:
            client.head_bucket(Bucket=bucket)
        except Exception:
            client.create_bucket(Bucket=bucket)


storage_service = StorageService()
