"""Global pytest fixtures ensuring isolated rate-limiter, Ed25519 test verification & engine cleanup."""
from __future__ import annotations

import io
import json
import uuid
from typing import List, Optional

import pytest

from app.core.config import settings
from app.core.ownership import generate_ed25519_keypair, sign_authorization_envelope
from app.core.rate_limit import auth_rate_limiter


@pytest.fixture(autouse=True)
def reset_security_runtime_state(tmp_path):
    auth_rate_limiter.reset()
    settings.TRUSTED_SIGNERS_DIR = str(tmp_path / "trusted-signers")
    settings.CYBERT_CONTAINER = False
    settings.RATE_LIMIT_STRESS_DOCKER_ONLY = True
    settings.STRICT_VERIFY = False
    yield
    auth_rate_limiter.reset()


async def crypto_verify_target(
    client,
    target_id: str,
    domain: str,
    *,
    allowed_hosts: Optional[List[str]] = None,
) -> None:
    """Verify a target via real Ed25519 signer registration & signed authorization upload."""
    key_id = f"test-signer-{uuid.uuid4().hex[:8]}"
    priv_pem, pub_pem = generate_ed25519_keypair()
    r_sig = await client.post("/api/v1/auth/signers", json={
        "key_id": key_id,
        "name": "Integration Test CA",
        "public_key_pem": pub_pem,
    })
    assert r_sig.status_code == 201, r_sig.text
    env = sign_authorization_envelope(
        key_id=key_id,
        private_key_pem=priv_pem,
        target_domain=domain,
        allowed_hosts=allowed_hosts or [domain],
        target_id=target_id,
    )
    r_doc = await client.post(
        f"/api/v1/targets/{target_id}/auth-doc",
        files={"file": ("auth.cauth", io.BytesIO(json.dumps(env).encode()), "application/json")},
    )
    assert r_doc.status_code == 200, r_doc.text
    assert r_doc.json()["crypto_verified"] is True
