"""
Phase 1 — Tests: Scope enforcement and Authorization guardrails.

These are unit tests that run without any network or database connection.
They validate the most critical safety constraints of the entire platform.
"""
from __future__ import annotations

import pytest

from app.core.scope import (
    ScopeAllowlist,
    ScopeViolation,
    SSRFBlocked,
    enforce_scope,
)


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_scope(**kwargs) -> ScopeAllowlist:
    defaults = {
        "allowed_hosts": ["example.com", "*.example.com"],
        "allowed_ips": [],
        "allowed_ports": {80, 443, 8080},
        "allow_internal": False,
    }
    defaults.update(kwargs)
    return ScopeAllowlist(**defaults)


# ── 1. Host allowlist ─────────────────────────────────────────────────────────

class TestHostAllowlist:
    def test_exact_host_allowed(self):
        scope = make_scope(allowed_hosts=["example.com"])
        assert scope.host_allowed("example.com") is True

    def test_wildcard_subdomain_allowed(self):
        scope = make_scope(allowed_hosts=["*.example.com"])
        assert scope.host_allowed("api.example.com")
        assert scope.host_allowed("staging.example.com")

    def test_wildcard_does_not_match_root(self):
        scope = make_scope(allowed_hosts=["*.example.com"])
        assert not scope.host_allowed("example.com")

    def test_out_of_scope_host_blocked(self):
        scope = make_scope(allowed_hosts=["example.com"])
        assert not scope.host_allowed("evil.com")

    def test_subdomain_not_in_scope(self):
        scope = make_scope(allowed_hosts=["example.com"])
        assert not scope.host_allowed("sub.example.com")


# ── 2. SSRF / RFC-1918 blocklist ──────────────────────────────────────────────

class TestSSRFBlocklist:
    """
    enforce_scope is called with resolve_dns=False for these tests
    so we can inject IP addresses without real DNS.
    We test _check_ssrf directly which is used internally.
    """
    from app.core.scope import _check_ssrf

    def test_loopback_blocked(self):
        from app.core.scope import _check_ssrf
        with pytest.raises(SSRFBlocked):
            _check_ssrf("127.0.0.1", "http://127.0.0.1/admin")

    def test_rfc1918_10_blocked(self):
        from app.core.scope import _check_ssrf
        with pytest.raises(SSRFBlocked):
            _check_ssrf("10.0.0.1", "http://10.0.0.1/")

    def test_rfc1918_172_blocked(self):
        from app.core.scope import _check_ssrf
        with pytest.raises(SSRFBlocked):
            _check_ssrf("172.16.0.1", "http://172.16.0.1/")

    def test_rfc1918_192_blocked(self):
        from app.core.scope import _check_ssrf
        with pytest.raises(SSRFBlocked):
            _check_ssrf("192.168.1.100", "http://192.168.1.100/")

    def test_link_local_aws_metadata_blocked(self):
        from app.core.scope import _check_ssrf
        with pytest.raises(SSRFBlocked):
            _check_ssrf("169.254.169.254", "http://169.254.169.254/latest/meta-data/")

    def test_public_ip_allowed(self):
        from app.core.scope import _check_ssrf
        # Should not raise
        _check_ssrf("203.0.113.1", "https://example.com/")

    def test_internal_allowed_when_scope_flag_set(self):
        """When allow_internal=True, RFC-1918 targets are permitted."""
        scope = ScopeAllowlist(
            allowed_hosts=["internal.corp"],
            allowed_ips=["10.0.0.0/8"],
            allowed_ports={80, 443},
            allow_internal=True,
        )
        # Should not raise — allow_internal bypasses SSRF check
        # We pass resolve_dns=False so it goes straight to allowlist check
        # (IP is in allowed_ips so host_ok || ip_ok passes too)
        assert scope.ip_allowed("10.0.0.5") is True  # Explicitly in allowlist
        enforce_scope("http://10.0.0.5/", scope, resolve_dns=False)


# ── 3. Port allowlist ─────────────────────────────────────────────────────────

class TestPortAllowlist:
    def test_allowed_port_passes(self):
        scope = make_scope(allowed_ports={80, 443})
        assert scope.port_allowed(443)

    def test_blocked_port_fails(self):
        scope = make_scope(allowed_ports={80, 443})
        assert not scope.port_allowed(3306)   # MySQL — not in scope

    def test_wildcard_port_allows_all(self):
        scope = make_scope()
        scope.allowed_ports = {"*"}
        assert scope.port_allowed(9999)


# ── 4. enforce_scope integration (no real DNS) ────────────────────────────────

class TestEnforceScopeNoDNS:
    """Tests that call enforce_scope with resolve_dns=False."""

    def test_in_scope_host_passes(self):
        scope = make_scope(allowed_hosts=["example.com"], allowed_ports={443})
        # Should not raise
        enforce_scope("https://example.com/page", scope, resolve_dns=False)

    def test_out_of_scope_host_raises(self):
        scope = make_scope(allowed_hosts=["example.com"])
        with pytest.raises(ScopeViolation):
            enforce_scope("https://evil.com/", scope, resolve_dns=False)

    def test_out_of_scope_port_raises(self):
        scope = make_scope(allowed_hosts=["example.com"], allowed_ports={443})
        with pytest.raises(ScopeViolation):
            enforce_scope("http://example.com:8888/", scope, resolve_dns=False)

    def test_metadata_host_always_blocked(self):
        """169.254.169.254 must be blocked even if in allowed_hosts (defence in depth)."""
        scope = ScopeAllowlist(
            allowed_hosts=["169.254.169.254"],
            allowed_ports={80},
            allow_internal=True,
        )
        with pytest.raises(SSRFBlocked):
            enforce_scope("http://169.254.169.254/latest/", scope, resolve_dns=False)

    def test_redirect_to_out_of_scope_raises(self):
        """Simulate what happens when a redirect goes off-scope."""
        scope = make_scope(allowed_hosts=["example.com"])
        with pytest.raises(ScopeViolation):
            # This simulates the redirect Location check
            enforce_scope("https://attacker.com/steal", scope, resolve_dns=False)


# ── 5. Scan authorization gate ────────────────────────────────────────────────

class TestAuthorizationGate:
    """
    Unit-test the API-layer validation logic for scan authorization.
    Uses Pydantic schema validation — no DB needed.
    """

    def test_active_scan_requires_confirmation(self):
        from pydantic import ValidationError
        from app.schemas.schemas import ScanCreate
        import uuid
        with pytest.raises(ValidationError) as exc_info:
            ScanCreate(
                target_id=uuid.uuid4(),
                mode="active",
                modules=["recon"],
                active_confirmed=False,   # ← Missing confirmation
            )
        assert "active_confirmed" in str(exc_info.value).lower() or \
               "active" in str(exc_info.value).lower()

    def test_passive_scan_does_not_require_confirmation(self):
        from app.schemas.schemas import ScanCreate
        import uuid
        scan = ScanCreate(
            target_id=uuid.uuid4(),
            mode="passive",
            modules=["recon"],
            active_confirmed=False,
        )
        assert scan.mode == "passive"

    def test_active_scan_with_confirmation_accepted(self):
        from app.schemas.schemas import ScanCreate
        import uuid
        scan = ScanCreate(
            target_id=uuid.uuid4(),
            mode="active",
            modules=["recon", "dast"],
            active_confirmed=True,
        )
        assert scan.active_confirmed is True


# ── 6. Module interface ───────────────────────────────────────────────────────

class TestModuleInterface:
    def test_recon_stub_registered(self):
        from app.modules import registry
        assert registry.get("recon") is not None

    def test_recon_stub_can_run_passive(self):
        from app.modules.recon import ReconModule
        mod = ReconModule()
        assert mod.can_run("passive") is True

    def test_recon_stub_can_run_active(self):
        from app.modules.recon import ReconModule
        mod = ReconModule()
        assert mod.can_run("active") is True

    def test_recon_stub_yields_nothing(self):
        from app.modules.recon import ReconModule
        from app.core.scope import ScopeAllowlist
        mod = ReconModule()
        scope = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={443})
        # Out-of-scope target must still raise ScopeViolation
        with pytest.raises(ScopeViolation):
            list(mod.run("https://evil.com", scope, "passive", {}))


# ── 7. RawFinding dedup key ───────────────────────────────────────────────────

class TestRawFinding:
    def test_dedup_key_stable(self):
        from app.modules.base import RawFinding
        f = RawFinding(
            module="recon",
            title="Missing HSTS",
            category="missing-header",
            severity="medium",
            url="https://example.com/",
            param=None,
        )
        key1 = f.dedup_key
        key2 = f.dedup_key
        assert key1 == key2

    def test_different_location_different_key(self):
        from app.modules.base import RawFinding
        f1 = RawFinding(module="recon", title="X", category="c", severity="low", url="https://a.com/")
        f2 = RawFinding(module="recon", title="X", category="c", severity="low", url="https://b.com/")
        assert f1.dedup_key != f2.dedup_key
