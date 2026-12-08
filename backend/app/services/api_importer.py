"""
API specification importer — OpenAPI/Swagger, Postman Collection v2.1, and HAR 1.2 (Phase 6).

Normalizes imported specs into a list of EndpointSpec objects for the
API & Business Logic module (M4) and Request Repeater.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin


@dataclass
class EndpointSpec:
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None
    source_format: str = "unknown"


def import_api_spec(raw_text: str, base_url: str = "") -> List[EndpointSpec]:
    """Auto-detect OpenAPI, Postman, or HAR JSON and return normalized EndpointSpecs."""
    data = json.loads(raw_text)

    if "openapi" in data or "swagger" in data:
        return _parse_openapi(data, base_url)
    if "info" in data and "item" in data:
        return _parse_postman(data, base_url)
    if "log" in data and "entries" in data.get("log", {}):
        return _parse_har(data)

    raise ValueError("Unrecognized API spec format. Expected OpenAPI 3/Swagger 2, Postman v2.1, or HAR 1.2 JSON.")


def _parse_openapi(data: Dict[str, Any], base_url: str) -> List[EndpointSpec]:
    servers = data.get("servers") or []
    resolved_base = base_url or (servers[0].get("url", "") if servers else "")
    endpoints: List[EndpointSpec] = []

    for path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "patch", "delete"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            q_params: Dict[str, str] = {}
            for p in op.get("parameters", []):
                if p.get("in") == "query" and p.get("name"):
                    q_params[p["name"]] = str(p.get("example", "test"))
            url = urljoin(resolved_base.rstrip("/") + "/", path.lstrip("/")) if resolved_base else path
            endpoints.append(
                EndpointSpec(
                    method=method.upper(),
                    url=url,
                    query_params=q_params,
                    source_format="openapi",
                )
            )
    return endpoints


def _parse_postman(data: Dict[str, Any], base_url: str) -> List[EndpointSpec]:
    endpoints: List[EndpointSpec] = []

    def _walk(items: List[Dict[str, Any]]) -> None:
        for item in items:
            if "item" in item:
                _walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method", "GET")).upper()
            raw_url = req.get("url", "")
            if isinstance(raw_url, dict):
                raw_url = raw_url.get("raw", "")
            if base_url and raw_url.startswith("/"):
                raw_url = urljoin(base_url.rstrip("/") + "/", raw_url.lstrip("/"))
            headers = {
                h["key"]: h.get("value", "")
                for h in req.get("header", [])
                if isinstance(h, dict) and h.get("key")
            }
            body = None
            if isinstance(req.get("body"), dict) and req["body"].get("mode") == "raw":
                raw_body = req["body"].get("raw", "")
                try:
                    body = json.loads(raw_body)
                except Exception:
                    body = raw_body
            endpoints.append(
                EndpointSpec(
                    method=method,
                    url=str(raw_url),
                    headers=headers,
                    body=body,
                    source_format="postman",
                )
            )

    _walk(data.get("item", []))
    return endpoints


def _parse_har(data: Dict[str, Any]) -> List[EndpointSpec]:
    endpoints: List[EndpointSpec] = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        url = req.get("url")
        if not url:
            continue
        method = str(req.get("method", "GET")).upper()
        headers = {
            h["name"]: h.get("value", "")
            for h in req.get("headers", [])
            if isinstance(h, dict) and h.get("name")
        }
        q_params = {
            q["name"]: q.get("value", "")
            for q in req.get("queryString", [])
            if isinstance(q, dict) and q.get("name")
        }
        body = None
        post_data = req.get("postData")
        if isinstance(post_data, dict) and post_data.get("text"):
            try:
                body = json.loads(post_data["text"])
            except Exception:
                body = post_data["text"]
        endpoints.append(
            EndpointSpec(
                method=method,
                url=url,
                headers=headers,
                query_params=q_params,
                body=body,
                source_format="har",
            )
        )
    return endpoints
