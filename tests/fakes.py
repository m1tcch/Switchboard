"""Test doubles shared across the suite."""

import json

import httpx

from switchboard import connectors
from switchboard.connectors.base import AuthMaterial, Connector, Result, Route
from switchboard.util import Refused, SwitchboardError


class StubConnector(Connector):
    """A tiny platform at https://api.test with a search endpoint and an items lookup."""
    platform = "stub"
    auth_methods = ("api_key",)
    routes = (
        Route("GET", r"api\.test", r"/v1/items", "items.list"),
        Route("POST", r"api\.test", r"/v1/search", "search"),
    )
    tools = {"list_items": "List items"}

    def validate_config(self, config):
        if "url" not in config:
            raise SwitchboardError("url required")
        return config

    def base_hosts(self, config):
        return {"api.test"}

    def check_query(self, query, options):
        if "DROP" in query:
            raise Refused("guard", "DROP is not allowed")

    def call_kind(self, tool, options):
        return "search" if tool == "query" else "lookup"

    def is_costly(self, ctx, query, options):
        return "costly" in query

    def auth(self, cred, connection, resource=None):
        return AuthMaterial(headers={"Authorization": f"Bearer {cred['api_key']}"}, cookies={})

    def sign_in_fields(self, method):
        return [{"name": "api_key", "label": "API key", "secret": True}]

    def sign_in(self, connection, method, inputs, http):
        if not inputs.get("api_key"):
            raise SwitchboardError("API key required")
        return {"api_key": inputs["api_key"]}

    def probe(self, ctx):
        ctx.http("GET", "https://api.test/v1/items")
        return {"write_capable": False, "identity": "stub-user", "detail": {}}

    def run_query(self, ctx, query, tr, options):
        r = ctx.http("POST", "https://api.test/v1/search",
                     json={"q": query, "from": tr.iso()[0] if tr else None, "to": tr.iso()[1] if tr else None})
        if r.status_code >= 400:
            raise SwitchboardError(f"Stub returned HTTP {r.status_code}: {r.text[:200]}")
        data = r.json()
        rows = data.get("rows", [])
        return Result(columns=sorted({k for row in rows for k in row}), rows=rows, raw=data)

    def lookup(self, ctx, tool, args):
        r = ctx.http("GET", "https://api.test/v1/items")
        rows = r.json().get("rows", [])
        return Result(columns=["id"], rows=rows, raw=r.json())


def register_stub(monkeypatch, conn=None):
    c = conn or StubConnector()
    monkeypatch.setitem(connectors.REGISTRY, c.platform, c)
    return c


def mock_platform(handler=None, calls=None):
    """MockTransport for api.test. `handler(request) -> httpx.Response` overrides the default."""
    calls = calls if calls is not None else []

    def _h(request: httpx.Request):
        calls.append(request)
        if handler:
            return handler(request)
        if request.url.path == "/v1/search":
            body = json.loads(request.content or b"{}")
            return httpx.Response(200, json={"rows": [{"q": body.get("q"), "n": 1}]})
        return httpx.Response(200, json={"rows": [{"id": 1}]})

    return httpx.MockTransport(_h), calls


def platform_fields(rows_or_cols):
    """Drop Switchboard's sb.* copies (normalize.py) to compare a connector's own output."""
    if rows_or_cols and isinstance(rows_or_cols[0], dict):
        return [{k: v for k, v in r.items() if not k.startswith("sb.")} for r in rows_or_cols]
    return [c for c in rows_or_cols if not c.startswith("sb.")]
