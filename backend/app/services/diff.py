"""
Scan-to-scan diff service (Phase 3).

Compares findings between two scans of the same target using `dedup_key`
to surface newly introduced ports/vulnerabilities, resolved findings, and unchanged ones.
"""
from __future__ import annotations

from typing import Any, Dict, List


def diff_findings(previous: List[Any], current: List[Any]) -> Dict[str, Any]:
    """
    Compare *previous* and *current* Finding lists.
    Returns dict with new, resolved, and unchanged findings + summary counts.
    """
    prev_map = {_key(f): f for f in previous}
    curr_map = {_key(f): f for f in current}

    new_items = [curr_map[k] for k in curr_map if k not in prev_map]
    resolved_items = [prev_map[k] for k in prev_map if k not in curr_map]
    unchanged_items = [curr_map[k] for k in curr_map if k in prev_map]

    return {
        "new_count": len(new_items),
        "resolved_count": len(resolved_items),
        "unchanged_count": len(unchanged_items),
        "new_ports": sorted({f.port for f in new_items if getattr(f, "port", None)}),
        "closed_ports": sorted({f.port for f in resolved_items if getattr(f, "port", None)}),
        "new": [_summarize(f) for f in new_items],
        "resolved": [_summarize(f) for f in resolved_items],
        "unchanged": [_summarize(f) for f in unchanged_items],
    }


def _key(f: Any) -> str:
    dk = getattr(f, "dedup_key", None)
    if dk:
        return str(dk)
    return f"{getattr(f, 'module', '')}:{getattr(f, 'category', '')}:{getattr(f, 'url', '')}:{getattr(f, 'port', '')}"


def _summarize(f: Any) -> Dict[str, Any]:
    return {
        "id": str(getattr(f, "id", "")),
        "module": getattr(f, "module", ""),
        "category": getattr(f, "category", ""),
        "title": getattr(f, "title", ""),
        "severity": getattr(f, "severity_raw", "info"),
        "port": getattr(f, "port", None),
        "url": getattr(f, "url", None),
        "cve_ids": getattr(f, "cve_ids", []),
    }
