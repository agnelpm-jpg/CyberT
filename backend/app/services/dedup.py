"""
Result deduplication and evidence secret-redaction helpers (Phase 4).

Guardrail: client secrets/tokens/passwords captured in HTTP evidence are
redacted before persistence or reporting.
"""
from __future__ import annotations

import re
from typing import Any, List, Tuple

from app.modules.base import RawFinding

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_REDACT_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization:\s*basic\s+)[^\s\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie:\s*[^=]+=)[^;\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key:\s*)[^\s\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([\"']?(?:password|passwd|secret|api_key|token|access_token)[\"']?\s*[:=]\s*[\"']?)([^\"'\s&,\r\n]{4,})"), r"\1[REDACTED]"),
]


def redact_secrets(text: str) -> str:
    """Redact sensitive headers, cookies, and tokens from evidence strings."""
    if not text:
        return text
    out = text
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def deduplicate_raw_findings(findings: List[RawFinding]) -> List[RawFinding]:
    """
    Deduplicate RawFindings by (category, url, param, file_path, port).
    If two tools (e.g. ZAP and Nuclei, or Recon and DAST) report the same issue,
    keep the one with higher severity / confirmed status.
    """
    best: dict[str, RawFinding] = {}
    for f in findings:
        loc = "|".join(filter(None, [
            f.url or "",
            f.param or "",
            f.file_path or "",
            str(f.port) if f.port else "",
        ]))
        key = f"{f.category}:{loc}"
        existing = best.get(key)
        if existing is None:
            best[key] = f
            continue
        new_score = (_SEV_RANK.get(f.severity.lower(), 0), int(f.confirmed))
        old_score = (_SEV_RANK.get(existing.severity.lower(), 0), int(existing.confirmed))
        if new_score > old_score:
            best[key] = f
    return list(best.values())
