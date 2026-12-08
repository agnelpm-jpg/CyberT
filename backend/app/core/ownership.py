"""
Target ownership verification & cryptographic signed authorization engine.

Verification mechanisms:
  1. DNS TXT record:  _cybert-verify.<domain>  TXT  "<token>"
  2. File token:      https://<domain>/.well-known/cybert-verify.txt  contains "<token>"
  3. Cryptographic Signed Auth (`signed_auth`): Ed25519 signature over canonical JSON
     authorization envelope matched against a registered trusted signer public key,
     non-expired validity window, and exact domain/scope matching.
  4. Operator Attestation (`operator_attestation`): Non-production / non-STRICT_VERIFY
     CLI workflow for verbal/call authorization, visibly labelled non-cryptographic.

Arbitrary file uploads (.pdf/.png/.jpg) without a valid cryptographic signature
ONLY attach evidence in `pending` state and never mark a target verified.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dns.asyncresolver
import structlog
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist

logger = structlog.get_logger(__name__)

VERIFY_TIMEOUT = settings.OWNERSHIP_VERIFY_TIMEOUT_SECS


class VerificationMethod(str, Enum):
    DNS_TXT = "dns_txt"
    FILE_TOKEN = "file_token"
    SIGNED_AUTH = "signed_auth"
    OPERATOR_ATTESTATION = "operator_attestation"


class VerificationStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"


class SignedAuthError(ValueError):
    """Raised when a signed authorization envelope fails cryptographic or scope checks."""


@dataclass(frozen=True)
class SignedAuthResult:
    key_id: str
    issuer: str
    expires_at: datetime
    allowed_hosts: List[str]
    allowed_modes: List[str]
    sha256: str


def generate_verification_token(target_id: str) -> str:
    """Generate a deterministic HMAC-SHA256 verification token for a target."""
    return "cybert-" + hmac.new(
        settings.SECRET_KEY.encode(),
        target_id.encode(),
        hashlib.sha256,
    ).hexdigest()[:32]


def canonical_envelope_bytes(payload: Dict[str, Any]) -> bytes:
    """Produce deterministic canonical JSON bytes over envelope claims (excluding `signature`)."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def generate_ed25519_keypair() -> Tuple[str, str]:
    """Return `(private_pem, public_pem)` for Ed25519 authorization signing."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def sign_authorization_envelope(
    *,
    key_id: str,
    private_key_pem: str,
    target_domain: str,
    allowed_hosts: Optional[List[str]] = None,
    allowed_modes: Optional[List[str]] = None,
    target_id: Optional[str] = None,
    issuer: str = "client-security-officer",
    valid_days: int = 30,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """Create and sign a CyberT authorization envelope JSON object with an Ed25519 key."""
    import secrets

    now = datetime.now(timezone.utc)
    payload: Dict[str, Any] = {
        "version": 1,
        "key_id": key_id,
        "target_domain": target_domain.lower().rstrip("."),
        "allowed_hosts": sorted({h.lower().rstrip(".") for h in (allowed_hosts or [target_domain])}),
        "allowed_modes": list(allowed_modes or ["passive", "active"]),
        "issuer": issuer,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=max(1, valid_days))).isoformat(),
        "nonce": nonce or secrets.token_hex(12),
    }
    if target_id:
        payload["target_id"] = str(target_id)

    priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise SignedAuthError("Private key must be an Ed25519 key.")
    sig = priv.sign(canonical_envelope_bytes(payload))
    payload["signature"] = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return payload


def _parse_iso_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise SignedAuthError(f"Signed authorization missing valid '{field}' timestamp.")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise SignedAuthError(f"Invalid ISO-8601 '{field}' timestamp.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def verify_signed_authorization_bytes(
    raw_bytes: bytes,
    *,
    expected_domain: str,
    expected_target_id: Optional[str],
    expected_hosts: Optional[List[str]],
    public_keys_by_id: Dict[str, str],
) -> SignedAuthResult:
    """
    Verify an Ed25519-signed CyberT JSON authorization envelope.
    Raises SignedAuthError if signature, key trust, expiration, or domain scope fails.
    """
    if not raw_bytes or len(raw_bytes) > 256 * 1024:
        raise SignedAuthError("Signed authorization JSON payload is empty or exceeds 256 KB.")

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise SignedAuthError("Signed authorization must be valid UTF-8 JSON envelope.") from exc

    if not isinstance(data, dict):
        raise SignedAuthError("Signed authorization payload must be a JSON object.")
    if data.get("version") != 1:
        raise SignedAuthError("Unsupported signed authorization version.")

    key_id = str(data.get("key_id") or "").strip()
    if not key_id or key_id not in public_keys_by_id:
        raise SignedAuthError("Unknown or untrusted signer key_id.")

    sig_b64 = data.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise SignedAuthError("Missing cryptographic signature field.")

    padded = sig_b64.strip() + "=" * (-len(sig_b64.strip()) % 4)
    try:
        signature = base64.urlsafe_b64decode(padded.encode("ascii"))
        pub_key = serialization.load_pem_public_key(public_keys_by_id[key_id].encode("utf-8"))
        if not isinstance(pub_key, Ed25519PublicKey):
            raise SignedAuthError("Registered signer public key is not Ed25519.")
        pub_key.verify(signature, canonical_envelope_bytes(data))
    except SignedAuthError:
        raise
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SignedAuthError("Cryptographic signature verification failed.") from exc

    now = datetime.now(timezone.utc)
    issued_at = _parse_iso_utc(data.get("issued_at"), "issued_at")
    expires_at = _parse_iso_utc(data.get("expires_at"), "expires_at")
    if issued_at > now + timedelta(minutes=5):
        raise SignedAuthError("Signed authorization issued_at is in the future.")
    if expires_at <= now:
        raise SignedAuthError("Signed authorization has expired.")

    signed_domain = str(data.get("target_domain") or "").lower().rstrip(".")
    norm_domain = expected_domain.lower().rstrip(".")
    if not signed_domain or signed_domain != norm_domain:
        raise SignedAuthError(
            f"Signed authorization domain '{signed_domain}' does not match target '{norm_domain}'."
        )

    signed_tid = data.get("target_id")
    if signed_tid and expected_target_id and str(signed_tid) != str(expected_target_id):
        raise SignedAuthError("Signed authorization target_id does not match target.")

    signed_hosts = {str(h).lower().rstrip(".") for h in (data.get("allowed_hosts") or []) if h}
    req_hosts = {str(h).lower().rstrip(".") for h in (expected_hosts or [norm_domain]) if h}
    if not signed_hosts or not req_hosts.issubset(signed_hosts):
        raise SignedAuthError("Target allowed_hosts exceed signed authorization scope.")

    allowed_modes = [str(m).lower() for m in (data.get("allowed_modes") or ["passive"]) if m]
    if not allowed_modes or not set(allowed_modes).issubset({"passive", "active"}):
        raise SignedAuthError("Signed authorization contains invalid allowed_modes.")

    issuer = str(data.get("issuer") or "unknown").strip() or "unknown"
    return SignedAuthResult(
        key_id=key_id,
        issuer=issuer,
        expires_at=expires_at,
        allowed_hosts=sorted(signed_hosts),
        allowed_modes=allowed_modes,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def load_trusted_disk_signers() -> Dict[str, str]:
    """Load `*.pub` PEM public keys from settings.TRUSTED_SIGNERS_DIR (`key_id` = file stem)."""
    signers: Dict[str, str] = {}
    root = Path(settings.TRUSTED_SIGNERS_DIR)
    if not root.exists() or not root.is_dir():
        return signers
    for pub_file in root.glob("*.pub"):
        if pub_file.is_symlink() or not pub_file.is_file():
            continue
        try:
            pem = pub_file.read_text(encoding="utf-8")
            serialization.load_pem_public_key(pem.encode("utf-8"))
            signers[pub_file.stem] = pem
        except Exception:
            continue
    return signers


def validate_evidence_magic_bytes(data: bytes, ext: str) -> bool:
    """Validate real magic bytes of uploaded evidence artifacts (.pdf, .png, .jpg/.jpeg)."""
    if not data:
        return False
    ext = ext.lower()
    if ext == ".pdf":
        return data.startswith(b"%PDF-")
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    return False


async def verify_dns_txt(domain: str, token: str) -> bool:
    """Check for TXT record: _cybert-verify.<domain> = <token>."""
    record_name = f"_cybert-verify.{domain}"
    try:
        async with asyncio.timeout(VERIFY_TIMEOUT):
            answers = await dns.asyncresolver.resolve(record_name, "TXT")
        for rdata in answers:
            for txt_string in rdata.strings:
                if txt_string.decode("utf-8", errors="ignore").strip() == token:
                    logger.info("dns_verification_success", domain=domain)
                    return True
    except Exception as exc:
        logger.warning("dns_verification_failed", domain=domain, error=str(exc))
    return False


async def verify_file_token(domain: str, token: str, scope: ScopeAllowlist) -> bool:
    """Check for file token at https://<domain>/.well-known/cybert-verify.txt."""
    url = f"https://{domain}/.well-known/cybert-verify.txt"
    url_http = f"http://{domain}/.well-known/cybert-verify.txt"

    async with ScopeEnforcingClient(scope, rate_limit_rps=1) as client:
        for target_url in [url, url_http]:
            try:
                async with asyncio.timeout(VERIFY_TIMEOUT):
                    resp = await client.get(target_url)
                if resp.status_code == 200 and resp.text.strip() == token:
                    logger.info("file_token_verification_success", domain=domain)
                    return True
            except Exception as exc:
                logger.warning("file_token_check_failed", url=target_url, error=str(exc))
    return False


async def verify_ownership(
    target_id: str,
    domain: str,
    method: VerificationMethod,
    scope: ScopeAllowlist,
    token: Optional[str] = None,
    *,
    crypto_verified: bool = False,
) -> VerificationStatus:
    """
    Verify target ownership.
    `SIGNED_AUTH` now strictly requires `crypto_verified=True` (verified Ed25519 envelope);
    simply uploading a document file no longer grants verification.
    """
    if token is None:
        token = generate_verification_token(target_id)

    if method == VerificationMethod.SIGNED_AUTH:
        if not crypto_verified:
            logger.warning("signed_auth_missing_crypto_proof", target_id=target_id, domain=domain)
            return VerificationStatus.FAILED
        logger.info("signed_auth_verified", target_id=target_id, domain=domain)
        return VerificationStatus.VERIFIED

    if method == VerificationMethod.DNS_TXT:
        ok = await verify_dns_txt(domain, token)
        return VerificationStatus.VERIFIED if ok else VerificationStatus.FAILED

    if method == VerificationMethod.FILE_TOKEN:
        ok = await verify_file_token(domain, token, scope)
        return VerificationStatus.VERIFIED if ok else VerificationStatus.FAILED

    return VerificationStatus.FAILED
