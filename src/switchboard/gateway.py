"""The only network egress to platforms.

Order for every request: connector allow-list → host belongs to this connection → credential →
connector auth material → caller identity headers → send → audit. A refusal happens before any
credential is read, and is audited.
"""

from __future__ import annotations

import threading
import time
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, NoReturn
from urllib.parse import urlsplit

import httpx

from . import caller, connectors
from .util import AuthRequired, Refused, SwitchboardError, canonical_json, sha256_hex

DEFAULT_TIMEOUT = 180.0
BUSY_STATUSES = (429, 503)  # the platform did not run the request: rate limit, quota or overload
BUSY_RETRIES = 2
BUSY_MAX_WAIT = 30.0
REQUEST_ID_HEADERS = ("request-id", "x-ms-request-id", "x-request-id", "x-opaque-id", "x-cs-traceid",
                      "x-goog-request-id")


def _no_cookie_jar() -> CookieJar:
    # Platform Set-Cookie must never stick to a shared client: it would outlive credential changes.
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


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
                                 cookies=_no_cookie_jar(),
                                 timeout=float(cfg.get("timeout_seconds", DEFAULT_TIMEOUT)))
                self._clients[key] = c
            return c

    def context(self, connection: dict, query_id: str | None = None, deadline: float | None = None,
                actor: str = "system") -> "RunContext":
        return RunContext(self, connection, query_id, deadline, actor)


def _retry_after(resp: httpx.Response, attempt: int) -> float:
    try:
        if "x-ratelimit-retryafter" in resp.headers:  # CrowdStrike: the epoch second the limit resets
            wait = float(resp.headers["x-ratelimit-retryafter"]) - time.time()
        else:
            wait = float(resp.headers.get("retry-after", ""))
    except ValueError:  # missing, or an HTTP date: back off 2 s, then 4 s
        wait = 2.0 * 2 ** attempt
    return min(max(wait, 0.0), BUSY_MAX_WAIT)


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
        try:
            resp = self._send(method, url, route, params, json, data, headers, resource, cred["secret"], ident)
            for attempt in range(BUSY_RETRIES):
                if resp.status_code not in BUSY_STATUSES:
                    break
                self.sleep(_retry_after(resp, attempt))  # raises the query timeout if it would pass the deadline
                resp = self._send(method, url, route, params, json, data, headers, resource,
                                  (self.repo.get_credential(conn["id"]) or cred)["secret"], ident)
            if resp.status_code == 401:
                new = self.connector.refresh(cred["secret"], conn, self.gateway.client_for(conn))
                if new:
                    self.repo.update_credential_secret(conn["id"], new)
                    resp = self._send(method, url, route, params, json, data, headers, resource, new, ident)
        except AuthRequired as e:
            self._reauth(str(e)[:300], e)
        if resp.status_code == 401:
            self._reauth("platform rejected the credential (401)")
        if 300 <= resp.status_code < 400:
            self._reauth(f"platform redirected to {resp.headers.get('location', '?')[:200]} (sign-in expired?)")
        if resp.status_code < 300 and "text/html" in resp.headers.get("content-type", ""):
            self._reauth("platform returned an HTML page instead of data (sign-in page?)")
        return resp

    def _reauth(self, reason: str, err: AuthRequired | None = None) -> NoReturn:
        conn = self.connection
        self.repo.set_connection_status(conn["id"], "needs_reauth", reason)
        self._audit("connection.needs_reauth", {"reason": reason})
        if err is not None:
            raise err
        raise AuthRequired(f"{conn['name']}: {reason}; sign in again in the Switchboard UI.")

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
