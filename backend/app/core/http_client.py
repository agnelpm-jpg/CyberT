"""
Scope-enforcing HTTP client with DNS rebinding prevention (IP pinning).

All scanner modules MUST use this client — never raw httpx/requests.
Scope and SSRF checks are run before every request and on every redirect,
and the TCP transport connects strictly to the pinned IP resolved during
validation so a second DNS lookup (DNS rebinding TOCTOU) cannot occur.
"""
from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpcore
from httpcore._backends.anyio import AnyIOBackend
import httpx
import structlog

from app.core.scope import (
    ScopeAllowlist,
    ScopeViolation,
    enforce_scope,
    resolve_host_ips,
    validate_target_ip,
)

logger = structlog.get_logger(__name__)

# Hard safety limits
_MAX_REDIRECTS = 10
_DEFAULT_TIMEOUT = 30.0


class _PinnedNetworkBackend(AnyIOBackend):
    """
    httpcore network backend that connects strictly to the IP address validated
    by enforce_scope(), preventing DNS rebinding between validation and TCP connect.
    """

    def __init__(self, scope: ScopeAllowlist, pinned_ips: Dict[Tuple[str, int], str]):
        self._scope = scope
        self._pinned_ips = pinned_ips

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[Any]] = None,
    ):
        host_norm = host.lower().rstrip(".")
        target_ip = self._pinned_ips.get((host_norm, port))

        if target_ip is None:
            # Resolve and validate now if not already cached for this hop
            try:
                ipaddress.ip_address(host_norm)
                target_ip = host_norm
            except ValueError:
                ips = resolve_host_ips(host_norm, port)
                if not ips:
                    raise ScopeViolation(f"Could not resolve hostname {host_norm!r}")
                for ip in ips:
                    validate_target_ip(ip, host_norm, allow_internal=self._scope.allow_internal)
                target_ip = ips[0]

        # Re-validate pinned IP right before opening the socket
        validate_target_ip(target_ip, host_norm, allow_internal=self._scope.allow_internal)
        if not self._scope.port_allowed(port):
            raise ScopeViolation(f"Port {port} is not in the allowed port set for this scan.")

        # Connect strictly to target_ip so no secondary DNS lookup occurs;
        # httpcore preserves the original hostname for HTTP Host & TLS SNI.
        return await super().connect_tcp(
            target_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class ScopeEnforcingClient:
    """
    Async HTTP client that enforces scope + SSRF + DNS pinning rules on every
    request and every redirect Location header.
    """

    def __init__(
        self,
        scope: ScopeAllowlist,
        *,
        rate_limit_rps: float = 5.0,
        timeout: float = _DEFAULT_TIMEOUT,
        headers: Optional[Dict[str, str]] = None,
        follow_redirects: bool = True,
    ):
        self.scope = scope
        self._rps = rate_limit_rps
        self._follow_redirects = follow_redirects
        self._min_interval = 1.0 / rate_limit_rps if rate_limit_rps > 0 else 0
        self._last_request_time: float = 0.0
        self._lock = asyncio.Lock()
        self._pinned_ips: Dict[Tuple[str, int], str] = {}

        base_headers = {
            "User-Agent": "CyberT-Scanner/0.1 (authorized security assessment)",
        }
        if headers:
            base_headers.update(headers)

        transport = httpx.AsyncHTTPTransport(
            trust_env=False,  # Prevent HTTP_PROXY/HTTPS_PROXY bypasses
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
        # Swap pool onto DNS-pinning backend while keeping httpx's TLS context
        ssl_context = transport._pool._ssl_context
        transport._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=20,
            max_keepalive_connections=10,
            network_backend=_PinnedNetworkBackend(scope, self._pinned_ips),
        )

        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers=base_headers,
            follow_redirects=False,  # Manual redirect loop validates each hop
            transport=transport,
            trust_env=False,
        )

    async def __aenter__(self):
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *args):
        await self._client.__aexit__(*args)

    async def _rate_limit(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last_request_time)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_time = time.monotonic()

    def _validate_and_pin(self, url: str) -> None:
        pinned_ip = enforce_scope(url, self.scope)
        if pinned_ip:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            self._pinned_ips[(host, port)] = pinned_ip

    async def request(
        self,
        method: str,
        url: str,
        *,
        follow_redirects: Optional[bool] = None,
        max_redirects: int = _MAX_REDIRECTS,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Make an HTTP request after enforcing scope and pinning DNS resolution.
        Manually follows redirects so each hop is re-validated & re-pinned.
        """
        should_follow = self._follow_redirects if follow_redirects is None else follow_redirects
        current_url = url
        redirect_count = 0

        while True:
            self._validate_and_pin(current_url)
            await self._rate_limit()

            logger.debug("http_request", method=method, url=current_url)
            response = await self._client.request(method, current_url, **kwargs)

            if should_follow and response.is_redirect and redirect_count < max_redirects:
                location = response.headers.get("location", "")
                if not location:
                    break
                next_url = urljoin(current_url, location)
                self._validate_and_pin(next_url)
                current_url = next_url
                redirect_count += 1
                method = "GET"
                kwargs.pop("content", None)
                kwargs.pop("data", None)
            else:
                return response

        return response

    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)
