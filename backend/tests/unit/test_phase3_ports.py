"""
Phase 3 unit tests — Ports & Services module, nmap XML parsing, CVE lookup, scan diffing.
"""
from __future__ import annotations

import pytest

from app.core.scope import ScopeAllowlist, ScopeViolation
from app.modules.ports import PortsModule, _parse_banner_product_version
from app.services.cve_lookup import lookup_cves_local
from app.services.diff import diff_findings


class TestNmapXmlAndBannerParsing:
    def test_parse_nmap_xml_extracts_open_ports_and_versions(self):
        xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open"/>
                <service name="http" product="Apache httpd" version="2.4.49"/>
              </port>
              <port protocol="tcp" portid="6379">
                <state state="open"/>
                <service name="redis" product="Redis key-value store" version="5.0.7"/>
              </port>
              <port protocol="tcp" portid="22">
                <state state="closed"/>
                <service name="ssh"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        results = PortsModule._parse_nmap_xml(xml)
        assert len(results) == 2
        assert results[0].port == 80
        assert results[0].product == "Apache httpd"
        assert results[0].version == "2.4.49"
        assert results[1].port == 6379

    def test_banner_product_version_extraction(self):
        prod, ver = _parse_banner_product_version("HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)")
        assert prod == "Apache"
        assert ver == "2.4.49"


class TestCVELookup:
    def test_known_vulnerable_apache_detected(self):
        cves = lookup_cves_local("Apache", "2.4.49")
        assert any(c.cve_id == "CVE-2021-41773" for c in cves)

    def test_known_vulnerable_redis_detected(self):
        cves = lookup_cves_local("Redis", "5.0.7")
        assert any(c.cve_id == "CVE-2022-0543" for c in cves)

    def test_safe_unknown_version_returns_empty(self):
        assert lookup_cves_local("CustomServer", "99.0.0") == []


class TestScopeAndDiff:
    def test_ports_module_enforces_scope(self):
        mod = PortsModule()
        scope = ScopeAllowlist(allowed_hosts=["example.com"], allowed_ports={80})
        with pytest.raises(ScopeViolation):
            list(mod.run("https://evil.com", scope, "passive", {}))

    def test_diff_findings_identifies_new_and_resolved_ports(self):
        class _F:
            def __init__(self, key, port, title):
                self.id = key
                self.dedup_key = key
                self.module = "ports"
                self.category = "open-port"
                self.title = title
                self.severity_raw = "info"
                self.port = port
                self.url = f"http://localhost:{port}"
                self.cve_ids = []

        prev = [_F("k1", 80, "Port 80"), _F("k2", 3306, "MySQL 3306")]
        curr = [_F("k1", 80, "Port 80"), _F("k3", 6379, "Redis 6379")]
        diff = diff_findings(prev, curr)
        assert diff["new_count"] == 1
        assert diff["resolved_count"] == 1
        assert diff["unchanged_count"] == 1
        assert diff["new_ports"] == [6379]
        assert diff["closed_ports"] == [3306]
