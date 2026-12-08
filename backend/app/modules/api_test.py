"""
M4 API & Business Logic module (Phase 6).

Capabilities:
  1. Safe Fuzzer (active mode): non-destructive type/length/boundary mutations
     detecting 5xx crashes and unhandled stack traces.
  2. Rate-Limit Detection (active mode): capped burst (default 8 requests) checking
     for 429 Too Many Requests / X-RateLimit-* headers.
  3. Token Entropy Analysis: collects N tokens (or analyzes provided samples),
     computes Shannon entropy, bit strength, and sequential predictability.
  4. Role-Based AuthZ Matrix (IDOR/BOLA): compares Role A vs Role B vs Unauthenticated
     access to object endpoints.
"""
from __future__ import annotations

import asyncio
import math
import re
from collections import Counter
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import structlog

from app.core.config import settings
from app.core.http_client import ScopeEnforcingClient
from app.core.scope import ScopeAllowlist, enforce_scope
from app.modules import register
from app.modules.base import BaseModule, RawFinding
from app.services.dedup import redact_secrets

logger = structlog.get_logger(__name__)

_FUZZ_VALUES: List[Any] = ["", "A" * 256, -1, 0, 999999999, "not-an-int", None]
_STACK_TRACE_RE = re.compile(r"(Traceback \(most recent call last\)|NullPointerException|SyntaxError|ReferenceError|SQLite|PG::)", re.I)


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not token:
        return 0.0
    counts = Counter(token)
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_tokens(tokens: List[str]) -> Dict[str, Any]:
    """Analyze a list of session/API tokens for entropy, length, and predictability."""
    cleaned = [t.strip() for t in tokens if t and t.strip()]
    if not cleaned:
        return {"count": 0, "weak": False, "reason": "no_tokens"}

    min_len = min(len(t) for t in cleaned)
    avg_bits_per_char = sum(shannon_entropy(t) for t in cleaned) / len(cleaned)
    avg_total_bits = avg_bits_per_char * (sum(len(t) for t in cleaned) / len(cleaned))

    all_numeric = all(t.isdigit() for t in cleaned)
    sequential = False
    if all_numeric and len(cleaned) >= 2:
        nums = [int(t) for t in cleaned]
        diffs = {nums[i + 1] - nums[i] for i in range(len(nums) - 1)}
        if len(diffs) == 1:
            sequential = True

    weak_reasons = []
    if min_len < 16:
        weak_reasons.append(f"short token length (min {min_len} chars < 16)")
    if avg_total_bits < 64.0:
        weak_reasons.append(f"low entropy ({avg_total_bits:.1f} bits < 64)")
    if sequential:
        weak_reasons.append("sequential numeric token pattern")
    elif all_numeric:
        weak_reasons.append("numeric-only token space")

    return {
        "count": len(cleaned),
        "min_length": min_len,
        "avg_total_bits": round(avg_total_bits, 2),
        "sequential": sequential,
        "weak": bool(weak_reasons),
        "reasons": weak_reasons,
    }


@register("api_test")
class ApiTestModule(BaseModule):
    name = "api_test"
    description = "M4 API & Business Logic — safe fuzzer, rate-limit detection, token entropy, role authz matrix"

    def can_run(self, mode: str) -> bool:
        return mode == "active"

    def run(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> Iterator[RawFinding]:
        async def _collect() -> List[RawFinding]:
            return [f async for f in self.run_async(target_url, scope, mode, config)]

        return iter(asyncio.run(_collect()))

    async def run_async(
        self,
        target_url: str,
        scope: ScopeAllowlist,
        mode: str,
        config: Dict[str, Any],
    ) -> AsyncIterator[RawFinding]:
        if mode != "active":
            return

        cfg = config or {}
        rps = float(cfg.get("rate_limit_rps", 10.0))
        endpoints: List[Dict[str, Any]] = list(cfg.get("endpoints") or [])
        enforce_scope(target_url, scope)

        async with ScopeEnforcingClient(scope, rate_limit_rps=rps) as client:
            if not endpoints and target_url:
                endpoints = await self._discover_endpoints(client, target_url, scope)

            # 1. Safe boundary/type fuzzer
            async for f in self._fuzz_endpoints(client, endpoints):
                yield f

            # 2. Rate-limit detection (honor Docker stress burst cap when inside container)
            rate_url = cfg.get("rate_limit_url") or (endpoints[0]["url"] if endpoints else target_url)
            if rate_url:
                default_burst = 40 if settings.in_docker else 8
                requested = max(1, int(cfg.get("rate_limit_burst") or default_burst))
                cap = (
                    int(settings.RATE_LIMIT_TEST_MAX_BURST)
                    if (settings.in_docker or not settings.RATE_LIMIT_STRESS_DOCKER_ONLY)
                    else 15
                )
                burst = min(requested, cap)
                f = await self._check_rate_limit(client, rate_url, burst=burst)
                if f is not None:
                    yield f

            # 3. Token entropy analysis (either provided tokens or collected from token_url)
            tokens: List[str] = list(cfg.get("sample_tokens") or [])
            token_url = cfg.get("token_url")
            if token_url and not tokens:
                tokens = await self._collect_tokens(client, token_url, count=5)
            if tokens:
                analysis = analyze_tokens(tokens)
                if analysis["weak"]:
                    yield RawFinding(
                        module=self.name,
                        source_tool="token-entropy",
                        title=f"Weak/predictable session or API tokens ({'; '.join(analysis['reasons'])})",
                        category="weak-token-entropy",
                        severity="high",
                        url=token_url or target_url,
                        cwe_ids=[330],
                        owasp_top10="A02:2021",
                        confirmed=True,
                        raw_output=f"Sampled {analysis['count']} tokens: min_len={analysis['min_length']}, avg_bits={analysis['avg_total_bits']}",
                        remediation_summary="Generate session and API tokens using a cryptographically secure PRNG (CSPRNG) with at least 128 bits of entropy.",
                    )

            # 4. Role-based AuthZ Matrix (IDOR / BOLA)
            authz_matrix = cfg.get("authz_matrix")
            if isinstance(authz_matrix, dict):
                async for f in self._check_authz_matrix(client, authz_matrix):
                    yield f

    async def _fuzz_endpoints(
        self, client: ScopeEnforcingClient, endpoints: List[Dict[str, Any]]
    ) -> AsyncIterator[RawFinding]:
        for ep in endpoints[:20]:
            url = ep.get("url", "")
            method = str(ep.get("method", "GET")).upper()
            q_params: Dict[str, Any] = dict(ep.get("query_params") or {})
            body = ep.get("body")
            headers = dict(ep.get("headers") or {})

            for param_name in list(q_params.keys())[:5]:
                for mut in _FUZZ_VALUES[:4]:
                    mutated_qs = dict(q_params)
                    mutated_qs[param_name] = "" if mut is None else str(mut)
                    parsed = urlparse(url)
                    fuzz_url = urlunparse(parsed._replace(query=urlencode(mutated_qs)))
                    try:
                        resp = await client.request(method, fuzz_url, headers=headers)
                    except Exception:
                        continue
                    if resp.status_code >= 500 or _STACK_TRACE_RE.search(resp.text or ""):
                        yield RawFinding(
                            module=self.name,
                            source_tool="api-fuzzer",
                            title=f"Server error / unhandled exception on boundary input for '{param_name}'",
                            category="api-error-handling",
                            severity="medium",
                            url=url,
                            param=param_name,
                            cwe_ids=[20, 209],
                            owasp_top10="A04:2021",
                            confirmed=True,
                            raw_output=f"HTTP {resp.status_code} on {param_name}={str(mut)[:40]}",
                            remediation_summary="Validate input types/ranges strictly and return generic 4xx errors without stack traces.",
                            extra={
                                "evidence": {
                                    "request_data": redact_secrets(f"{method} {fuzz_url}"),
                                    "response_excerpt": redact_secrets((resp.text or "")[:600]),
                                }
                            },
                        )
                        break

            if isinstance(body, dict):
                for field_name in list(body.keys())[:5]:
                    for mut in _FUZZ_VALUES[:4]:
                        mutated_body = dict(body)
                        mutated_body[field_name] = mut
                        try:
                            resp = await client.request(method, url, headers=headers, json=mutated_body)
                        except Exception:
                            continue
                        if resp.status_code >= 500 or _STACK_TRACE_RE.search(resp.text or ""):
                            yield RawFinding(
                                module=self.name,
                                source_tool="api-fuzzer",
                                title=f"Server error / unhandled exception on JSON field '{field_name}'",
                                category="api-error-handling",
                                severity="medium",
                                url=url,
                                param=field_name,
                                cwe_ids=[20, 209],
                                owasp_top10="A04:2021",
                                confirmed=True,
                                raw_output=f"HTTP {resp.status_code} on JSON field {field_name}={repr(mut)[:40]}",
                                remediation_summary="Validate JSON schema types/constraints and handle malformed inputs gracefully with 400 Bad Request.",
                            )
                            break

    async def _discover_endpoints(
        self, client: ScopeEnforcingClient, target_url: str, scope: ScopeAllowlist
    ) -> List[Dict[str, Any]]:
        """Auto-extract parameterized links and forms when running `max` scan without --spec."""
        discovered: List[Dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        parsed = urlparse(target_url)
        q_root = {k: (v[0] if v else "1") for k, v in parse_qs(parsed.query).items()}
        discovered.append({"method": "GET", "url": target_url, "query_params": q_root})
        seen.add(("GET", target_url))

        try:
            resp = await client.get(target_url)
            html = resp.text or ""
        except Exception:
            return discovered

        for href in re.findall(r"""href\s*=\s*["']([^"'#]+)["']""", html, re.I):
            abs_u = urljoin(target_url, href)
            p = urlparse(abs_u)
            if not p.query or p.scheme not in ("http", "https"):
                continue
            try:
                enforce_scope(abs_u, scope)
            except Exception:
                continue
            if ("GET", abs_u) not in seen and len(discovered) < 15:
                seen.add(("GET", abs_u))
                discovered.append({
                    "method": "GET",
                    "url": abs_u,
                    "query_params": {k: (v[0] if v else "1") for k, v in parse_qs(p.query).items()},
                })

        for form_m in re.finditer(r"""<form\b([^>]*)>(.*?)</form>""", html, re.I | re.S):
            attrs, inner = form_m.group(1) or "", form_m.group(2) or ""
            act = re.search(r"""action\s*=\s*["']([^"']*)["']""", attrs, re.I)
            meth = re.search(r"""method\s*=\s*["']?([a-z]+)["']?""", attrs, re.I)
            method = (meth.group(1) if meth else "GET").upper()
            if method not in ("GET", "POST"):
                method = "GET"
            f_url = urljoin(target_url, act.group(1) if act and act.group(1) else target_url)
            try:
                enforce_scope(f_url, scope)
            except Exception:
                continue
            inputs = {n: "test" for n in re.findall(r"""name\s*=\s*["']([^"']+)["']""", inner, re.I)[:5]}
            if inputs and (method, f_url) not in seen and len(discovered) < 15:
                seen.add((method, f_url))
                discovered.append({"method": method, "url": f_url, "query_params": inputs})

        return discovered

    async def _check_rate_limit(
        self, client: ScopeEnforcingClient, url: str, *, burst: int = 8
    ) -> Optional[RawFinding]:
        statuses: List[int] = []
        has_rl_headers = False
        first_429_at: Optional[int] = None
        for idx in range(1, burst + 1):
            try:
                resp = await client.get(url)
            except Exception:
                return None
            statuses.append(resp.status_code)
            if any(h.lower().startswith("x-ratelimit") or h.lower() == "retry-after" for h in resp.headers):
                has_rl_headers = True
            if resp.status_code == 429:
                first_429_at = idx
                break

        if first_429_at is not None:
            return RawFinding(
                module=self.name,
                source_tool="rate-limit-check",
                title=f"Rate limiting enforced (HTTP 429 triggered at request {first_429_at}/{burst})",
                category="rate-limit-enforced",
                severity="info",
                url=url,
                cwe_ids=[],
                owasp_top10="A04:2021",
                confirmed=True,
                raw_output=f"HTTP 429 tripped on request #{first_429_at} of {burst}; observed statuses={statuses}",
                remediation_summary="No action needed if this rate-limit threshold aligns with expected application capacity.",
            )

        if not has_rl_headers:
            return RawFinding(
                module=self.name,
                source_tool="rate-limit-check",
                title=f"No rate limiting detected after {burst}-request burst",
                category="missing-rate-limit",
                severity="medium",
                url=url,
                cwe_ids=[307, 770],
                owasp_top10="A04:2021",
                confirmed=True,
                raw_output=f"Burst of {burst} requests returned statuses: {statuses}",
                remediation_summary="Enforce per-IP and per-account rate limiting (returning HTTP 429 with Retry-After) on authentication and API endpoints.",
            )
        return None

    async def _collect_tokens(
        self, client: ScopeEnforcingClient, url: str, *, count: int = 5
    ) -> List[str]:
        tokens: List[str] = []
        for _ in range(count):
            try:
                resp = await client.get(url)
                for cookie in resp.headers.get_list("set-cookie"):
                    val = cookie.split(";", 1)[0].split("=", 1)[-1].strip()
                    if val:
                        tokens.append(val)
                hdr_tok = resp.headers.get("x-session-token") or resp.headers.get("authorization")
                if hdr_tok:
                    tokens.append(hdr_tok.replace("Bearer ", "").strip())
            except Exception:
                continue
        return tokens

    async def _check_authz_matrix(
        self, client: ScopeEnforcingClient, matrix: Dict[str, Any]
    ) -> AsyncIterator[RawFinding]:
        role_a = dict(matrix.get("role_a_headers") or {})
        role_b = dict(matrix.get("role_b_headers") or {})
        urls: List[str] = list(matrix.get("object_urls") or [])

        for obj_url in urls:
            try:
                resp_a = await client.get(obj_url, headers=role_a)
            except Exception:
                continue
            if resp_a.status_code != 200 or not (resp_a.text or "").strip():
                continue

            # Check Role B (horizontal privilege escalation / IDOR / BOLA)
            if role_b:
                try:
                    resp_b = await client.get(obj_url, headers=role_b)
                    if resp_b.status_code == 200 and resp_b.text == resp_a.text:
                        yield RawFinding(
                            module=self.name,
                            source_tool="authz-matrix",
                            title="Broken Object Level Authorization (IDOR/BOLA): Role B accessed Role A resource",
                            category="idor-bola",
                            severity="high",
                            url=obj_url,
                            cwe_ids=[639],
                            owasp_top10="A01:2021",
                            confirmed=True,
                            raw_output=f"Role A: 200 ({len(resp_a.text)}B), Role B: 200 ({len(resp_b.text)}B)",
                            remediation_summary="Enforce object-level ownership and role checks server-side on every API resource access.",
                            extra={
                                "evidence": {
                                    "request_data": redact_secrets(f"GET {obj_url} (Role B)"),
                                    "response_excerpt": redact_secrets(resp_b.text[:500]),
                                }
                            },
                        )
                except Exception:
                    pass

            # Check unauthenticated access
            try:
                resp_anon = await client.get(obj_url)
                if resp_anon.status_code == 200 and resp_anon.text == resp_a.text:
                    yield RawFinding(
                        module=self.name,
                        source_tool="authz-matrix",
                        title="Missing authentication on protected object endpoint",
                        category="broken-authz",
                        severity="critical",
                        url=obj_url,
                        cwe_ids=[306],
                        owasp_top10="A01:2021",
                        confirmed=True,
                        raw_output=f"Unauthenticated GET {obj_url} returned 200 matching authenticated response",
                        remediation_summary="Require valid authentication and authorization on all non-public API endpoints.",
                    )
            except Exception:
                pass
