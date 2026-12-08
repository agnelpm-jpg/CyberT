"""
M1 Recon / Passive module.

Checks:
  - Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
    Referrer-Policy, Permissions-Policy) & server/tech banner leaks
  - Cookie flags (Secure, HttpOnly, SameSite)
  - CORS misconfigurations (wildcard + credentials, reflected Origin, null Origin)
  - Redirect chain (HTTP->HTTPS, cross-domain hops) & mixed content & open redirect params
  - TLS (wraps testssl.sh when available; Python ssl fallback)
  - DNS records (A, AAAA, MX, NS, TXT, CNAME), SPF, DKIM, DMARC, subdomain takeover candidates
  - RDAP / WHOIS (domain age, registrar, nameservers)

Every HTTP/network call to the target goes through ScopeEnforcingClient / enforce_scope.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import socket
import ssl
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import dns.asyncresolver
import httpx
import structlog

from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.process_runner import run_isolated_subprocess
from app.core.scope import (
    ScopeAllowlist,
    ScopeViolation,
    SSRFBlocked,
    enforce_scope,
    resolve_host_ips,
    validate_target_ip,
)
from app.core.validators import ValidationError, validate_domain
from app.modules import register
from app.modules.base import BaseModule, RawFinding

logger = structlog.get_logger(__name__)

_SECURITY_HEADERS: List[Tuple[str, str, str, int, str]] = [
    (
        "content-security-policy",
        "Missing Content-Security-Policy (CSP) header",
        "medium",
        693,
        "Add a strict Content-Security-Policy header (e.g. default-src 'self'; script-src 'self') to mitigate XSS and data injection.",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options header",
        "low",
        693,
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
    ),
    (
        "x-frame-options",
        "Missing X-Frame-Options header (Clickjacking risk)",
        "medium",
        1021,
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and/or CSP frame-ancestors) to prevent clickjacking.",
    ),
    (
        "referrer-policy",
        "Missing Referrer-Policy header",
        "low",
        200,
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer' to prevent leaking sensitive URLs in Referer headers.",
    ),
    (
        "permissions-policy",
        "Missing Permissions-Policy header",
        "info",
        693,
        "Set a Permissions-Policy header to restrict browser features (camera, microphone, geolocation) to trusted origins.",
    ),
]

_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")

_OPEN_REDIRECT_PARAMS = {
    "next", "redirect", "redirect_uri", "redirect_url", "url",
    "return", "returnto", "return_url", "goto", "dest", "destination", "continue",
}

_TAKEOVER_PROVIDERS = (
    "github.io", "herokuapp.com", "s3.amazonaws.com", "azurewebsites.net",
    "pantheonsite.io", "fastly.net", "cloudfront.net", "netlify.app",
)

_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail")


def _is_local_or_ip(host: str) -> bool:
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@register("recon")
class ReconModule(BaseModule):
    name = "recon"
    description = "M1 Recon/Passive — headers, cookies, CORS, TLS, redirects, mixed content, DNS/SPF/DMARC, RDAP"

    def can_run(self, mode: str) -> bool:
        return True

    def run(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> Iterator[RawFinding]:
        async def _collect() -> List[RawFinding]:
            return [f async for f in self.run_async(target_url, scope, mode, config)]

        findings = asyncio.run(_collect())
        return iter(findings)

    async def run_async(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> AsyncIterator[RawFinding]:
        depth = (config or {}).get("depth", "standard")
        rps = float((config or {}).get("rate_limit_rps", 5.0))
        parsed = urlparse(target_url)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        enforce_scope(target_url, scope)

        async with ScopeEnforcingClient(scope, rate_limit_rps=rps) as client:
            hops, final_resp = await self._trace_redirects(client, target_url)
            for f in self._analyze_redirect_hops(target_url, hops):
                yield f

            if final_resp is not None:
                final_url = str(final_resp.url)
                is_https = urlparse(final_url).scheme == "https"

                for f in self._check_headers(final_resp, final_url, is_https):
                    yield f
                for f in self._check_cookies(final_resp, final_url, is_https):
                    yield f
                for f in self._check_html_body(final_resp.text, final_url, is_https):
                    yield f

                async for f in self._check_cors(client, final_url):
                    yield f

                if parsed.scheme == "http" and depth != "quick":
                    if not any(urlparse(u).scheme == "https" for _, u in hops):
                        yield RawFinding(
                            module=self.name,
                            source_tool="httpx",
                            title="Site served over unencrypted HTTP without HTTPS redirect",
                            category="cleartext-http",
                            severity="high",
                            url=target_url,
                            cwe_ids=[319],
                            owasp_top10="A02:2021",
                            confirmed=True,
                            remediation_summary="Serve the site over HTTPS and redirect all HTTP (port 80) traffic to HTTPS with a 301/308 redirect and HSTS.",
                        )

                if mode == "active":
                    async for f in self._check_trace_method(client, final_url):
                        yield f

        if parsed.scheme == "https":
            async for f in self._check_tls(hostname, port, target_url, scope):
                yield f

        if not _is_local_or_ip(hostname):
            async for f in self._check_dns(hostname, target_url):
                yield f

            if depth in ("standard", "deep", "max"):
                async for f in self._check_rdap_whois(hostname, target_url):
                    yield f

    async def _trace_redirects(
        self, client: ScopeEnforcingClient, start_url: str, max_hops: int = 10
    ) -> Tuple[List[Tuple[int, str]], Optional[httpx.Response]]:
        hops: List[Tuple[int, str]] = []
        current = start_url
        resp: Optional[httpx.Response] = None

        for _ in range(max_hops):
            try:
                resp = await client.request("GET", current, follow_redirects=False)
            except (ScopeViolation, SSRFBlocked) as exc:
                logger.warning("recon_redirect_blocked", url=current, reason=str(exc))
                raise
            except Exception as exc:
                logger.warning("recon_fetch_failed", url=current, error=str(exc))
                return hops, None

            hops.append((resp.status_code, current))
            if resp.is_redirect and "location" in resp.headers:
                next_url = urljoin(current, resp.headers["location"])
                enforce_scope(next_url, client.scope)
                current = next_url
            else:
                break

        return hops, resp

    def _analyze_redirect_hops(
        self, start_url: str, hops: List[Tuple[int, str]]
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []
        if len(hops) <= 1:
            return findings

        hosts = {urlparse(u).hostname for _, u in hops}
        if len(hosts) > 1:
            chain_str = " -> ".join(f"{code} {u}" for code, u in hops)
            findings.append(
                RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="Cross-domain redirect chain detected",
                    category="redirect-chain",
                    severity="info",
                    url=start_url,
                    cwe_ids=[601],
                    owasp_top10="A01:2021",
                    confirmed=True,
                    raw_output=chain_str,
                    remediation_summary="Review cross-domain redirects to ensure all redirect targets are intentional and validated against an allowlist.",
                )
            )
        return findings

    def _check_headers(
        self, resp: httpx.Response, url: str, is_https: bool
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        for hdr, title, sev, cwe, rem in _SECURITY_HEADERS:
            if hdr == "x-frame-options":
                csp = headers_lower.get("content-security-policy", "")
                if "frame-ancestors" in csp.lower():
                    continue
            if hdr not in headers_lower:
                findings.append(
                    RawFinding(
                        module=self.name,
                        source_tool="httpx",
                        title=title,
                        category="missing-header",
                        severity=sev,
                        url=url,
                        param=hdr,
                        cwe_ids=[cwe],
                        owasp_top10="A05:2021",
                        confirmed=True,
                        remediation_summary=rem,
                    )
                )

        if is_https and "strict-transport-security" not in headers_lower:
            findings.append(
                RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    category="missing-header",
                    severity="medium",
                    url=url,
                    param="strict-transport-security",
                    cwe_ids=[319],
                    owasp_top10="A02:2021",
                    confirmed=True,
                    remediation_summary="Set 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.",
                )
            )

        for banner in _BANNER_HEADERS:
            if banner in headers_lower:
                findings.append(
                    RawFinding(
                        module=self.name,
                        source_tool="httpx",
                        title=f"Server technology banner exposed ({banner}: {headers_lower[banner]})",
                        category="info-disclosure",
                        severity="info",
                        url=url,
                        param=banner,
                        cwe_ids=[200],
                        owasp_top10="A05:2021",
                        confirmed=True,
                        raw_output=f"{banner}: {headers_lower[banner]}",
                        remediation_summary=f"Suppress or strip the '{banner}' response header at the reverse proxy or application server.",
                    )
                )

        return findings

    def _check_cookies(
        self, resp: httpx.Response, url: str, is_https: bool
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []
        set_cookies = resp.headers.get_list("set-cookie")

        for raw_cookie in set_cookies:
            cookie = SimpleCookie()
            try:
                cookie.load(raw_cookie)
            except Exception:
                continue

            for name, morsel in cookie.items():
                raw_lower = raw_cookie.lower()
                if is_https and not morsel["secure"]:
                    findings.append(
                        RawFinding(
                            module=self.name,
                            source_tool="httpx",
                            title=f"Cookie '{name}' missing Secure flag",
                            category="insecure-cookie",
                            severity="medium",
                            url=url,
                            param=name,
                            cwe_ids=[614],
                            owasp_top10="A02:2021",
                            confirmed=True,
                            raw_output=raw_cookie,
                            remediation_summary=f"Add the 'Secure' attribute to cookie '{name}' so it is only transmitted over HTTPS.",
                        )
                    )
                if not morsel["httponly"]:
                    findings.append(
                        RawFinding(
                            module=self.name,
                            source_tool="httpx",
                            title=f"Cookie '{name}' missing HttpOnly flag",
                            category="insecure-cookie",
                            severity="medium",
                            url=url,
                            param=name,
                            cwe_ids=[1004],
                            owasp_top10="A05:2021",
                            confirmed=True,
                            raw_output=raw_cookie,
                            remediation_summary=f"Add the 'HttpOnly' attribute to cookie '{name}' to prevent client-side script access via document.cookie.",
                        )
                    )
                if "samesite" not in raw_lower:
                    findings.append(
                        RawFinding(
                            module=self.name,
                            source_tool="httpx",
                            title=f"Cookie '{name}' missing SameSite attribute",
                            category="insecure-cookie",
                            severity="low",
                            url=url,
                            param=name,
                            cwe_ids=[1275],
                            owasp_top10="A01:2021",
                            confirmed=True,
                            raw_output=raw_cookie,
                            remediation_summary=f"Set 'SameSite=Lax' or 'SameSite=Strict' on cookie '{name}' to reduce CSRF exposure.",
                        )
                    )
        return findings

    async def _check_cors(
        self, client: ScopeEnforcingClient, url: str
    ) -> AsyncIterator[RawFinding]:
        evil_origin = "https://evil-cors-check.example"
        for test_origin in (evil_origin, "null"):
            try:
                resp = await client.get(url, headers={"Origin": test_origin})
            except Exception:
                continue

            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower() == "true"

            if acao == "*" and acac:
                yield RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="CORS wildcard origin combined with Allow-Credentials: true",
                    category="cors-misconfig",
                    severity="high",
                    url=url,
                    cwe_ids=[942],
                    owasp_top10="A01:2021",
                    confirmed=True,
                    raw_output=f"ACAO: {acao}, ACAC: {acac}",
                    remediation_summary="Never combine 'Access-Control-Allow-Origin: *' with 'Access-Control-Allow-Credentials: true'. Restrict ACAO to an explicit allowlist of trusted origins.",
                )
                break
            elif acao == evil_origin:
                sev = "high" if acac else "medium"
                yield RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="CORS reflects arbitrary Origin header",
                    category="cors-misconfig",
                    severity=sev,
                    url=url,
                    cwe_ids=[942],
                    owasp_top10="A01:2021",
                    confirmed=True,
                    raw_output=f"Origin: {test_origin} -> ACAO: {acao}, ACAC: {acac}",
                    remediation_summary="Validate the Origin header against a strict allowlist of trusted domains instead of reflecting it dynamically.",
                )
            elif test_origin == "null" and acao == "null":
                yield RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="CORS allows 'null' Origin",
                    category="cors-misconfig",
                    severity="medium",
                    url=url,
                    cwe_ids=[942],
                    owasp_top10="A01:2021",
                    confirmed=True,
                    raw_output=f"Origin: null -> ACAO: {acao}, ACAC: {acac}",
                    remediation_summary="Remove 'null' from allowed CORS origins; sandboxed iframes and local files can forge 'Origin: null'.",
                )

    async def _check_trace_method(
        self, client: ScopeEnforcingClient, url: str
    ) -> AsyncIterator[RawFinding]:
        """Non-destructive check for HTTP TRACE XST reflection."""
        canary = "CyberT-Trace-Check-79"
        try:
            resp = await client.request("TRACE", url, headers={"X-CyberT-Trace": canary})
            if resp.status_code == 200 and canary in (resp.text or ""):
                yield RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title="HTTP TRACE method enabled (Cross-Site Tracing exposure)",
                    category="xst-trace",
                    severity="low",
                    url=url,
                    cwe_ids=[693],
                    owasp_top10="A05:2021",
                    confirmed=True,
                    raw_output=f"TRACE {url} -> HTTP 200 reflected custom header",
                    remediation_summary="Disable the HTTP TRACE/TRACK methods on web servers and reverse proxies.",
                )
        except Exception:
            return

    def _check_html_body(
        self, html: str, url: str, is_https: bool
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []
        if not html:
            return findings

        if is_https:
            mixed_matches = re.findall(
                r"""(?:src|href)\s*=\s*["'](http://[^"'\s>]+)["']""",
                html,
                flags=re.IGNORECASE,
            )
            if mixed_matches:
                sample = ", ".join(mixed_matches[:5])
                findings.append(
                    RawFinding(
                        module=self.name,
                        source_tool="httpx",
                        title=f"Mixed content detected ({len(mixed_matches)} HTTP subresource reference(s) on HTTPS page)",
                        category="mixed-content",
                        severity="medium",
                        url=url,
                        cwe_ids=[319],
                        owasp_top10="A02:2021",
                        confirmed=True,
                        raw_output=sample,
                        remediation_summary="Load all scripts, stylesheets, images, and iframes over HTTPS instead of HTTP.",
                    )
                )

        link_urls = re.findall(r"""(?:href|action)\s*=\s*["']([^"']+)["']""", html, flags=re.IGNORECASE)
        candidate_params = set()
        for link in link_urls:
            qs = parse_qs(urlparse(link).query)
            for p in qs:
                if p.lower() in _OPEN_REDIRECT_PARAMS:
                    candidate_params.add(p)

        for param in sorted(candidate_params):
            findings.append(
                RawFinding(
                    module=self.name,
                    source_tool="httpx",
                    title=f"Potential open-redirect parameter candidate '{param}'",
                    category="open-redirect-candidate",
                    severity="info",
                    url=url,
                    param=param,
                    cwe_ids=[601],
                    owasp_top10="A01:2021",
                    confirmed=False,
                    remediation_summary=f"Ensure parameter '{param}' validates redirect destinations against a strict allowlist or relative-path check.",
                )
            )

        return findings

    async def _check_tls(
        self, host: str, port: int, url: str, scope: ScopeAllowlist
    ) -> AsyncIterator[RawFinding]:
        pinned_ip = enforce_scope(url, scope) or host
        validate_target_ip(pinned_ip, url, allow_internal=scope.allow_internal)
        testssl_bin = shutil.which("testssl.sh") or shutil.which("testssl")

        if testssl_bin:
            async for f in self._run_testssl(
                testssl_bin, host, port, url, pinned_ip=pinned_ip, allow_internal=scope.allow_internal
            ):
                yield f
            return

        for f in await asyncio.to_thread(
            self._python_tls_check,
            host,
            port,
            url,
            pinned_ip=pinned_ip,
            allow_internal=scope.allow_internal,
        ):
            yield f

    async def _run_testssl(
        self,
        bin_path: str,
        host: str,
        port: int,
        url: str,
        *,
        pinned_ip: Optional[str] = None,
        allow_internal: bool = False,
    ) -> AsyncIterator[RawFinding]:
        target_spec = f"{host}:{port}"
        cmd = [bin_path, "--jsonfile", "-", "--quiet", "--fast"]
        if pinned_ip and pinned_ip != host:
            cmd.extend(["--ip", pinned_ip])
        cmd.append(target_spec)
        try:
            res = await run_isolated_subprocess(
                cmd,
                timeout=60.0,
                cpu_secs=settings.SUBPROCESS_CPU_SECS,
                memory_mb=settings.SUBPROCESS_MEMORY_MB,
            )
            data = json.loads(res.stdout or "[]")
            for item in data:
                sev = str(item.get("severity", "INFO")).lower()
                if sev in ("ok", "info"):
                    continue
                mapped_sev = "high" if sev in ("critical", "high") else ("medium" if sev == "medium" else "low")
                yield RawFinding(
                    module=self.name,
                    source_tool="testssl.sh",
                    title=f"TLS: {item.get('id', 'issue')} — {item.get('finding', '')}",
                    category="tls-weakness",
                    severity=mapped_sev,
                    url=url,
                    port=port,
                    cwe_ids=[326],
                    owasp_top10="A02:2021",
                    confirmed=True,
                    raw_output=json.dumps(item),
                    remediation_summary="Disable deprecated TLS protocols/ciphers and ensure a valid, trusted certificate chain.",
                )
        except Exception as exc:
            logger.warning("testssl_failed_fallback", error=str(exc))
            for f in await asyncio.to_thread(
                self._python_tls_check,
                host,
                port,
                url,
                pinned_ip=pinned_ip or host,
                allow_internal=allow_internal,
            ):
                yield f

    def _python_tls_check(
        self,
        host: str,
        port: int,
        url: str,
        *,
        pinned_ip: Optional[str] = None,
        allow_internal: bool = False,
    ) -> List[RawFinding]:
        findings: List[RawFinding] = []
        ctx = ssl.create_default_context()
        cert = None
        tls_version = None
        connect_host = pinned_ip or host
        try:
            ipaddress.ip_address(connect_host)
            connect_ip = connect_host
        except ValueError:
            ips = resolve_host_ips(connect_host, port)
            if not ips:
                return findings
            for ip in ips:
                validate_target_ip(ip, url, allow_internal=allow_internal)
            connect_ip = ips[0]
        validate_target_ip(connect_ip, url, allow_internal=allow_internal)

        try:
            with socket.create_connection((connect_ip, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
        except ssl.SSLCertVerificationError as exc:
            findings.append(
                RawFinding(
                    module=self.name,
                    source_tool="python-ssl",
                    title=f"TLS certificate verification failed: {exc.verify_message}",
                    category="tls-cert-invalid",
                    severity="high",
                    url=url,
                    port=port,
                    cwe_ids=[295],
                    owasp_top10="A02:2021",
                    confirmed=True,
                    remediation_summary="Install a valid TLS certificate signed by a trusted CA with matching Subject Alternative Names.",
                )
            )
            return findings
        except Exception as exc:
            logger.debug("python_tls_connect_failed", host=host, port=port, error=str(exc))
            return findings

        if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(
                RawFinding(
                    module=self.name,
                    source_tool="python-ssl",
                    title=f"Deprecated TLS protocol negotiated: {tls_version}",
                    category="tls-weakness",
                    severity="high",
                    url=url,
                    port=port,
                    cwe_ids=[326],
                    owasp_top10="A02:2021",
                    confirmed=True,
                    remediation_summary="Disable TLS 1.0/1.1 and enable only TLS 1.2 and TLS 1.3.",
                )
            )

        if cert and "notAfter" in cert:
            expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append(
                    RawFinding(
                        module=self.name,
                        source_tool="python-ssl",
                        title="TLS certificate has expired",
                        category="tls-cert-expired",
                        severity="high",
                        url=url,
                        port=port,
                        cwe_ids=[298],
                        owasp_top10="A02:2021",
                        confirmed=True,
                        remediation_summary="Renew and deploy a valid TLS certificate immediately.",
                    )
                )
            elif days_left < 30:
                findings.append(
                    RawFinding(
                        module=self.name,
                        source_tool="python-ssl",
                        title=f"TLS certificate expiring soon ({days_left} days remaining)",
                        category="tls-cert-expiring",
                        severity="medium",
                        url=url,
                        port=port,
                        cwe_ids=[298],
                        owasp_top10="A02:2021",
                        confirmed=True,
                        remediation_summary="Renew the TLS certificate and enable automated renewal (e.g. ACME/Certbot).",
                    )
                )
        return findings

    async def _check_dns(self, domain: str, url: str) -> AsyncIterator[RawFinding]:
        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 5.0

        txt_records: List[str] = []
        try:
            ans = await resolver.resolve(domain, "TXT")
            txt_records = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in ans]
        except Exception:
            pass

        spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
        if not spf_records:
            yield RawFinding(
                module=self.name,
                source_tool="dnspython",
                title="Missing SPF DNS record",
                category="dns-email-security",
                severity="low",
                url=url,
                cwe_ids=[290],
                owasp_top10="A05:2021",
                confirmed=True,
                remediation_summary="Publish an SPF TXT record (e.g. 'v=spf1 include:... -all') to prevent email spoofing.",
            )
        elif any("+all" in r.lower() for r in spf_records):
            yield RawFinding(
                module=self.name,
                source_tool="dnspython",
                title="Permissive SPF record (+all allows any sender)",
                category="dns-email-security",
                severity="medium",
                url=url,
                cwe_ids=[290],
                owasp_top10="A05:2021",
                confirmed=True,
                raw_output="; ".join(spf_records),
                remediation_summary="Replace '+all' with '-all' (hard fail) or '~all' in the SPF TXT record.",
            )

        dmarc_records: List[str] = []
        try:
            ans = await resolver.resolve(f"_dmarc.{domain}", "TXT")
            dmarc_records = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in ans]
        except Exception:
            pass

        if not any("v=dmarc1" in r.lower() for r in dmarc_records):
            yield RawFinding(
                module=self.name,
                source_tool="dnspython",
                title="Missing DMARC DNS record",
                category="dns-email-security",
                severity="medium",
                url=url,
                cwe_ids=[290],
                owasp_top10="A05:2021",
                confirmed=True,
                remediation_summary="Publish a '_dmarc' TXT record with 'v=DMARC1; p=quarantine;' or 'p=reject;' to enforce email authentication.",
            )
        elif any("p=none" in r.lower() for r in dmarc_records):
            yield RawFinding(
                module=self.name,
                source_tool="dnspython",
                title="DMARC policy set to p=none (monitoring only)",
                category="dns-email-security",
                severity="low",
                url=url,
                cwe_ids=[290],
                owasp_top10="A05:2021",
                confirmed=True,
                raw_output="; ".join(dmarc_records),
                remediation_summary="Upgrade DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject' once alignment is verified.",
            )

        dkim_found = False
        for sel in _DKIM_SELECTORS:
            try:
                await resolver.resolve(f"{sel}._domainkey.{domain}", "TXT")
                dkim_found = True
                break
            except Exception:
                continue
        if not dkim_found:
            yield RawFinding(
                module=self.name,
                source_tool="dnspython",
                title="No common DKIM selector found",
                category="dns-email-security",
                severity="info",
                url=url,
                cwe_ids=[290],
                owasp_top10="A05:2021",
                confirmed=False,
                remediation_summary="Ensure DKIM signing is configured for outbound mail using a published selector._domainkey TXT record.",
            )

        try:
            cname_ans = await resolver.resolve(domain, "CNAME")
            for r in cname_ans:
                target_cname = str(r.target).rstrip(".").lower()
                if any(target_cname.endswith(p) for p in _TAKEOVER_PROVIDERS):
                    try:
                        await resolver.resolve(target_cname, "A")
                    except dns.asyncresolver.NXDOMAIN:
                        yield RawFinding(
                            module=self.name,
                            source_tool="dnspython",
                            title=f"Potential subdomain takeover: dangling CNAME to {target_cname}",
                            category="subdomain-takeover",
                            severity="high",
                            url=url,
                            cwe_ids=[284],
                            owasp_top10="A05:2021",
                            confirmed=False,
                            raw_output=f"{domain} CNAME {target_cname} (NXDOMAIN)",
                            remediation_summary="Remove the dangling CNAME DNS record or claim the target resource on the third-party provider.",
                        )
                    except Exception:
                        pass
        except Exception:
            pass

    async def _check_rdap_whois(
        self, domain: str, url: str
    ) -> AsyncIterator[RawFinding]:
        try:
            clean_domain = validate_domain(domain)
            current_url = f"https://rdap.org/domain/{clean_domain}"
            resp = None
            for _ in range(3):
                parsed = urlparse(current_url)
                if parsed.scheme != "https" or not parsed.hostname:
                    return
                rdap_scope = ScopeAllowlist(
                    allowed_hosts=[parsed.hostname.lower()],
                    allowed_ports={443},
                    allow_internal=False,
                )
                async with ScopeEnforcingClient(
                    rdap_scope, rate_limit_rps=2.0, timeout=10.0, follow_redirects=False
                ) as http:
                    resp = await http.get(current_url)
                if resp.is_redirect and resp.headers.get("location"):
                    nxt = urljoin(current_url, resp.headers["location"])
                    if urlparse(nxt).scheme != "https":
                        return
                    current_url = nxt
                    continue
                break

            if resp is None or resp.status_code != 200:
                return
            data = resp.json()
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    reg_str = ev.get("eventDate", "")
                    try:
                        reg_dt = datetime.fromisoformat(reg_str.replace("Z", "+00:00"))
                        age_days = (datetime.now(timezone.utc) - reg_dt).days
                        if age_days < 90:
                            yield RawFinding(
                                module=self.name,
                                source_tool="rdap",
                                title=f"Newly registered domain ({age_days} days old)",
                                category="domain-age",
                                severity="info",
                                url=url,
                                cwe_ids=[200],
                                owasp_top10="A05:2021",
                                confirmed=True,
                                raw_output=f"Registered: {reg_str}",
                                remediation_summary="Verify domain registration details and monitor for lookalike/phishing domains.",
                            )
                    except ValueError:
                        pass
        except Exception as exc:
            logger.debug("rdap_lookup_skipped", domain=domain, error=str(exc))
