"""
Phase 2 unit tests — Recon/Passive checks (headers, cookies, CORS, mixed content,
redirect chain, open-redirect params, HTML reporter).
"""
from __future__ import annotations

import httpx

from app.modules.recon import ReconModule
from app.services.reporter import render_html_report


def _make_response(
    url: str = "https://example.com/",
    headers: list[tuple[str, str]] | None = None,
    text: str = "<html><body>OK</body></html>",
    status_code: int = 200,
) -> httpx.Response:
    return httpx.Response(
        status_code=status_code,
        headers=headers or [],
        text=text,
        request=httpx.Request("GET", url),
    )


class TestReconHeadersAndCookies:
    def test_missing_headers_detected_with_cwe_and_remediation(self):
        mod = ReconModule()
        resp = _make_response(
            url="https://example.com/",
            headers=[("server", "nginx/1.18.0")],
        )
        findings = mod._check_headers(resp, "https://example.com/", is_https=True)
        categories = {f.category for f in findings}
        params = {f.param for f in findings}
        assert "missing-header" in categories
        assert "info-disclosure" in categories
        assert "content-security-policy" in params
        assert "strict-transport-security" in params
        assert "x-frame-options" in params
        assert "server" in params
        for f in findings:
            assert f.cwe_ids
            assert f.remediation_summary

    def test_csp_frame_ancestors_satisfies_x_frame_options(self):
        mod = ReconModule()
        resp = _make_response(
            url="https://example.com/",
            headers=[
                ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
                ("strict-transport-security", "max-age=31536000"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "geolocation=()"),
            ],
        )
        findings = mod._check_headers(resp, "https://example.com/", is_https=True)
        assert findings == []

    def test_insecure_cookie_flags_detected(self):
        mod = ReconModule()
        resp = _make_response(
            url="https://example.com/",
            headers=[("set-cookie", "sessionid=abc123; Path=/")],
        )
        findings = mod._check_cookies(resp, "https://example.com/", is_https=True)
        titles = " ".join(f.title for f in findings)
        assert "Secure" in titles
        assert "HttpOnly" in titles
        assert "SameSite" in titles


class TestReconHtmlAndRedirects:
    def test_mixed_content_and_open_redirect_detected(self):
        mod = ReconModule()
        html = """
        <html><body>
          <script src="http://cdn.example.com/app.js"></script>
          <a href="/login?next=/admin">Login</a>
        </body></html>
        """
        findings = mod._check_html_body(html, "https://example.com/", is_https=True)
        cats = {f.category for f in findings}
        assert "mixed-content" in cats
        assert "open-redirect-candidate" in cats

    def test_cross_domain_redirect_flagged(self):
        mod = ReconModule()
        hops = [(302, "http://a.example.com/"), (200, "https://b.example.com/")]
        findings = mod._analyze_redirect_hops("http://a.example.com/", hops)
        assert len(findings) == 1
        assert findings[0].category == "redirect-chain"


class TestHtmlReporter:
    def test_render_html_report_escapes_and_includes_findings(self):
        html_out = render_html_report(
            target_name="Test App",
            target_url="http://127.0.0.1:3000",
            scan_id="scan-123",
            mode="passive",
            depth="standard",
            findings=[
                {
                    "title": "Missing CSP <script>",
                    "category": "missing-header",
                    "severity_raw": "medium",
                    "cwe_ids": [693],
                    "owasp_top10": "A05:2021",
                    "url": "http://127.0.0.1:3000/",
                    "param": "content-security-policy",
                    "remediation_summary": "Add CSP",
                    "risk_score": 5.0,
                }
            ],
        )
        assert "CyberT Security Assessment Report" in html_out
        assert "Missing CSP &lt;script&gt;" in html_out
        assert "CWE-693" in html_out
        assert "A05:2021" in html_out
