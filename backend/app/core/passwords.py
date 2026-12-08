"""
Password, API key, and session token hashing utilities.

Uses Python's bcrypt C-extension directly with SHA-256 pre-hashing (`bcrypt-sha256`)
to avoid the 72-byte silent truncation caveat while remaining compatible with Python 3.13.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Tuple

import bcrypt


_BCRYPT_SHA256_PREFIX = "bcrypt-sha256$"


def _prehash_password(password: str) -> bytes:
    """Digest arbitrary-length UTF-8 password into a fixed 44-byte base64 ASCII token."""
    digest = hashlib.sha256(password.encode("utf-8")).digest()
    return base64.b64encode(digest)


def hash_password(password: str) -> str:
    """Hash a password with bcrypt-sha256 (per-password random salt)."""
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(password) > 1024:
        raise ValueError("Password exceeds maximum length of 1024 characters.")
    prehashed = _prehash_password(password)
    hashed = bcrypt.hashpw(prehashed, bcrypt.gensalt(rounds=12)).decode("ascii")
    return f"{_BCRYPT_SHA256_PREFIX}{hashed}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt-sha256 or legacy bcrypt hash."""
    if not password or not stored_hash:
        return False
    try:
        if stored_hash.startswith(_BCRYPT_SHA256_PREFIX):
            raw_hash = stored_hash[len(_BCRYPT_SHA256_PREFIX):].encode("ascii")
            return bcrypt.checkpw(_prehash_password(password), raw_hash)
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 72:
            return False
        return bcrypt.checkpw(pw_bytes, stored_hash.encode("ascii"))
    except Exception:
        return False


def generate_api_key(prefix: str = "cybert") -> Tuple[str, str, str]:
    """
    Generate a new API key `(raw_key, key_prefix, sha256_hex_digest)`.
    The raw key is shown only once at creation time; only prefix + digest are persisted.
    """
    secret_part = secrets.token_urlsafe(32)
    raw = f"{prefix}_{secret_part}"
    return raw, raw[:14], hash_secret_token(raw)


def hash_secret_token(token: str, *, pepper: str = "") -> str:
    """Compute a fixed-length cryptographic digest for high-entropy API/session tokens."""
    if pepper:
        return hmac.new(
            pepper.encode("utf-8"),
            token.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    """Constant-time string comparison for hashes/tokens."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
