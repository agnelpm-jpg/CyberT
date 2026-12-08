"""
Ephemeral loopback HTTP / CONNECT egress proxy enforcing CyberT ScopeAllowlist.

Routes external CLI subprocesses (e.g. `git clone`, `nuclei`) strictly through
`127.0.0.1:<ephemeral_port>`, where every destination host/port/IP is validated
through `enforce_scope()` and connected using the DNS-pinned IP address only.
"""
from __future__ import annotations

import asyncio
import contextlib
from typing import Optional, Tuple
from urllib.parse import urlsplit

import structlog

from app.core.scope import (
    ScopeAllowlist,
    ScopeViolation,
    SSRFBlocked,
    enforce_scope,
    validate_target_ip,
)

logger = structlog.get_logger(__name__)

_HEADER_READ_LIMIT = 32768


class LoopbackEgressProxy:
    """Async loopback HTTP/CONNECT proxy that prevents subprocess SSRF & DNS rebinding."""

    def __init__(self, scope: ScopeAllowlist, *, connect_timeout: float = 10.0):
        self.scope = scope
        self.connect_timeout = connect_timeout
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> str:
        self._server = await asyncio.start_server(
            self._handle_client,
            host="127.0.0.1",
            port=0,
        )
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.proxy_url

    async def __aexit__(self, *args) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        upstream_writer: Optional[asyncio.StreamWriter] = None
        try:
            raw_head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=self.connect_timeout,
            )
        except Exception:
            await self._close_writer(writer)
            return

        if len(raw_head) > _HEADER_READ_LIMIT:
            await self._send_error(writer, 431, "Request headers too large")
            return

        try:
            head_text = raw_head.decode("latin-1")
            lines = head_text.split("\r\n")
            req_line = lines[0].strip()
            method, target, version = req_line.split(" ", 2)
        except Exception:
            await self._send_error(writer, 400, "Malformed proxy request")
            return

        method_upper = method.upper()
        try:
            if method_upper == "CONNECT":
                host, port = self._parse_connect_authority(target)
                check_url = f"https://{host}:{port}/"
                pinned_ip = enforce_scope(check_url, self.scope)
                pinned_ip = self._require_validated_ip(pinned_ip, host, check_url)
                up_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(pinned_ip, port),
                    timeout=self.connect_timeout,
                )
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await self._relay_bidirectional(reader, writer, up_reader, upstream_writer)
            else:
                parsed = urlsplit(target)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                    raise ScopeViolation(f"Unsupported proxy URL scheme: {target!r}")
                port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
                pinned_ip = enforce_scope(target, self.scope)
                pinned_ip = self._require_validated_ip(pinned_ip, parsed.hostname, target)

                path_q = parsed.path or "/"
                if parsed.query:
                    path_q = f"{path_q}?{parsed.query}"

                forwarded_headers = []
                for hdr in lines[1:]:
                    if not hdr:
                        continue
                    low = hdr.lower()
                    if low.startswith("proxy-connection:") or low.startswith("proxy-authorization:"):
                        continue
                    forwarded_headers.append(hdr)
                if not any(h.lower().startswith("host:") for h in forwarded_headers):
                    forwarded_headers.insert(0, f"Host: {parsed.netloc}")
                forwarded_headers.append("Connection: close")

                up_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(pinned_ip, port),
                    timeout=self.connect_timeout,
                )
                req_bytes = (
                    f"{method_upper} {path_q} {version}\r\n"
                    + "\r\n".join(forwarded_headers)
                    + "\r\n\r\n"
                ).encode("latin-1")
                upstream_writer.write(req_bytes)
                await upstream_writer.drain()
                await self._relay_bidirectional(reader, writer, up_reader, upstream_writer)
        except (ScopeViolation, SSRFBlocked) as exc:
            logger.warning("egress_proxy_blocked", target=target, reason=str(exc))
            await self._send_error(writer, 403, f"Blocked by CyberT egress scope: {exc}")
        except Exception as exc:
            logger.debug("egress_proxy_upstream_error", target=target, error=str(exc))
            await self._send_error(writer, 502, "Upstream proxy connection failed")
        finally:
            await self._close_writer(upstream_writer)
            await self._close_writer(writer)

    @staticmethod
    def _parse_connect_authority(authority: str) -> Tuple[str, int]:
        if authority.startswith("["):
            host_end = authority.find("]")
            if host_end == -1:
                raise ScopeViolation("Invalid IPv6 CONNECT authority")
            host = authority[1:host_end]
            rest = authority[host_end + 1:]
            port = int(rest[1:]) if rest.startswith(":") else 443
            return host.lower(), port
        if ":" in authority:
            host, port_s = authority.rsplit(":", 1)
            return host.lower(), int(port_s)
        return authority.lower(), 443

    def _require_validated_ip(self, pinned_ip: Optional[str], host: str, url: str) -> str:
        ip = pinned_ip or host
        validate_target_ip(ip, url, allow_internal=self.scope.allow_internal)
        return ip

    @staticmethod
    async def _send_error(writer: asyncio.StreamWriter, code: int, message: str) -> None:
        with contextlib.suppress(Exception):
            body = message.encode("utf-8", errors="ignore")
            hdr = (
                f"HTTP/1.1 {code} Error\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
        with contextlib.suppress(Exception):
            writer.close()

    @staticmethod
    async def _close_writer(writer: Optional[asyncio.StreamWriter]) -> None:
        if writer is None:
            return
        with contextlib.suppress(Exception):
            writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(16384)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                if writer.can_write_eof():
                    writer.write_eof()

    async def _relay_bidirectional(
        self,
        client_r: asyncio.StreamReader,
        client_w: asyncio.StreamWriter,
        up_r: asyncio.StreamReader,
        up_w: asyncio.StreamWriter,
    ) -> None:
        await asyncio.gather(
            self._pipe(client_r, up_w),
            self._pipe(up_r, client_w),
            return_exceptions=True,
        )
