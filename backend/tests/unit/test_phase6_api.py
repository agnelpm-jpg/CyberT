"""
Phase 6 unit tests — OpenAPI/Postman/HAR importer & token entropy analysis.
"""
from __future__ import annotations

import json

from app.modules.api_test import ApiTestModule, analyze_tokens
from app.services.api_importer import import_api_spec


class TestApiSpecImporter:
    def test_import_openapi_json(self):
        spec = json.dumps({
            "openapi": "3.0.0",
            "servers": [{"url": "http://localhost:8888"}],
            "paths": {
                "/api/users": {
                    "get": {"parameters": [{"name": "role", "in": "query", "example": "user"}]}
                }
            },
        })
        eps = import_api_spec(spec)
        assert len(eps) == 1
        assert eps[0].method == "GET"
        assert eps[0].url == "http://localhost:8888/api/users"
        assert eps[0].query_params == {"role": "user"}

    def test_import_postman_v2_collection(self):
        spec = json.dumps({
            "info": {"name": "Test", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [{
                "name": "Login",
                "request": {
                    "method": "POST",
                    "url": "http://localhost:8888/api/login",
                    "header": [{"key": "Content-Type", "value": "application/json"}],
                    "body": {"mode": "raw", "raw": '{"email":"a@b.com"}'},
                },
            }],
        })
        eps = import_api_spec(spec)
        assert len(eps) == 1
        assert eps[0].method == "POST"
        assert eps[0].body == {"email": "a@b.com"}

    def test_import_har_1_2(self):
        spec = json.dumps({
            "log": {
                "entries": [{
                    "request": {
                        "method": "GET",
                        "url": "http://localhost:8888/api/orders?id=1",
                        "headers": [{"name": "Authorization", "value": "Bearer tok"}],
                        "queryString": [{"name": "id", "value": "1"}],
                    }
                }]
            }
        })
        eps = import_api_spec(spec)
        assert len(eps) == 1
        assert eps[0].source_format == "har"


class TestTokenEntropyAndGating:
    def test_sequential_short_tokens_flagged_weak(self):
        res = analyze_tokens(["10001", "10002", "10003", "10004"])
        assert res["weak"] is True
        assert res["sequential"] is True

    def test_high_entropy_tokens_pass(self):
        res = analyze_tokens([
            "f8a3c9e1b7d2405a9f6e3c1b2a4d8f7e",
            "9b2e4d1a7c8f305e6a1b9d4c7f2e8a3b",
        ])
        assert res["weak"] is False

    def test_api_test_module_only_runs_in_active_mode(self):
        mod = ApiTestModule()
        assert mod.can_run("passive") is False
        assert mod.can_run("active") is True
