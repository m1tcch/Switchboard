"""The only network egress to platforms.

Order for every request: connector allow-list → host belongs to this connection → credential →
connector auth material → caller identity headers → send → audit. A refusal happens before any
credential is read, and is audited.
"""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import caller, connectors
from .util import AuthRequired, Refused, SwitchboardError, canonical_json, sha256_hex

DEFAULT_TIMEOUT = 180.0
REQUEST_ID_HEADERS = ("request-id", "x-ms-request-id", "x-request-id", "x-opaque-id", "x-cs-traceid",
                      "x-goog-request-id")


class Gateway:
    def __init__(self, repo, transport: httpx.BaseTransport | None = None):
        self.repo = repo
        self.transport = transport
        self._clients: dict[str, httpx.Client] = {}
        self._lock = threading.Lock()

    def client_for(self, connection: dict, cert: tuple | None = None) -> httpx.Client:
        cfg = connection["config"]
        key = sha256_hex(canonical_json([connection["id"], cfg, cert]))
        with self._lock:
            c = self._clients.get(key)
            if c is None:
                verify: Any = cfg.get("ca_cert") or cfg.get("verify_tls", True)
                c = httpx.Client(transport=self.transport, verify=verify, cert=cert, follow_redirects=False,
                                 timeout=float(cfg.get("timeout_seconds", DEFAULT_TIMEOUT)))
                self._clients[key] = c
            return c

    def context(self, connection: dict, query_id: str | None = None, deadline: float | None = None,
                actor: str = "system") -> "RunContext":
        return RunContext(self, connection, query_id, deadline, actor)


class RunContext:
    def __init__(self, gateway: Gateway, connection: dict, query_id: str | None, deadline: float | None,
                 actor: str):
        self.gateway = gateway
        self.repo = gateway.repo
        self.connection = connection
        self.connector = connectors.get(connection["platform"])
        self.query_id = query_id
        self.deadline = deadline
        self.actor = actor
        self.http_calls = 0
        self.cache: dict[str, Any] = {}

    def _audit(self, action: str, details: dict) -> None:
        self.repo.audit(self.connection["case_id"], action, self.actor,
                        {"connection": self.connection["name"], "query_id": self.query_id, **details})

    def sleep(self, seconds: float) -> None:
        if self.deadline is not None and time.monotonic() + seconds > self.deadline:
            raise SwitchboardError("Query timed out waiting for the platform.")
        time.sleep(seconds)

    def http(self, method: str, url: str, *, params: dict | None = None, json: Any = None, data: Any = None,
             headers: dict | None = None, resource: str | None = None) -> httpx.Response:
        method = method.upper()
        conn = self.connection
        body = json if json is not None else data
        try:
            route = self.connector.check_http(method, url, params, body)
            host = (urlsplit(url).hostname or "").lower()
            if host not in self.connector.base_hosts(conn["config"]):
                raise Refused("allowlist", f"host {host} is not part of connection {conn['name']}")
        except Refused as e:
            self._audit("http.refused", {"method": method, "url": url.split("?")[0], "reason": e.reason})
            raise
        cred = self.repo.get_credential(conn["id"])
        if cred is None or cred.get("secret") is None:
            self.repo.set_connection_status(conn["id"], "needs_reauth", "no credential")
            raise AuthRequired(f"Connection {conn['name']} has no credential: sign in again in the Switchboard UI.")
        ident = caller.headers(conn.get("caller"))
        resp = self._send(method, url, route, params, json, data, headers, resource, cred["secret"], ident)
        if resp.status_code == 401:
            new = self.connector.refresh(cred["secret"], conn, self.gateway.client_for(conn))
            if new:
                self.repo.update_credential_secret(conn["id"], new)
                resp = self._send(method, url, route, params, json, data, headers, resource, new, ident)
            if resp.status_code == 401:
                self.repo.set_connection_status(conn["id"], "needs_reauth", "platform rejected the credential (401)")
                raise AuthRequired(f"{conn['name']} rejected the credential (401): sign in again in the "
                                   "Switchboard UI.")
        return resp

    def _send(self, method, url, route, params, json, data, headers, resource, secret, ident) -> httpx.Response:
        conn = self.connection
        mat = self.connector.auth(secret, conn, resource)
        if mat.updated_secret:
            self.repo.update_credential_secret(conn["id"], mat.updated_secret)
        h = {**ident, **(headers or {}), **mat.headers}
        client = self.gateway.client_for(conn, mat.cert)
        t0 = time.monotonic()
        try:
            resp = client.request(method, url, params=params, json=json, data=data, headers=h,
                                  cookies=mat.cookies or None)
        except httpx.HTTPError as e:
            self.http_calls += 1
            self._audit("http.error", {"route": route, "method": method, "url": url.split("?")[0],
                                       "error": f"{type(e).__name__}: {e}"[:500]})
            raise SwitchboardError(f"Network error contacting {conn['name']}: {type(e).__name__}") from None
        self.http_calls += 1
        rid = next((resp.headers[k] for k in REQUEST_ID_HEADERS if k in resp.headers), None)
        self._audit("http.request", {
            "route": route, "method": method, "url": url.split("?")[0],
            "param_keys": sorted(params) if params else [], "status": resp.status_code,
            "ms": int((time.monotonic() - t0) * 1000), "platform_request_id": rid,
            "user_agent": ident.get("User-Agent"), "bytes": len(resp.content)})
        return resp
