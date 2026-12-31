"""Read-only HTTP gateway.

Every outbound call the harness makes goes through `ReadOnlyGateway.request`,
which enforces an explicit (method, host, path) allow-list. Anything not on the
list — any write, update, delete, run-playbook, comment-create, etc. — is refused
*before* a token is even acquired, and the refusal is audited.

Some read operations in the Sentinel ARM API are POSTs (listing an incident's
alerts / entities); those exact paths are allow-listed and nothing else is.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from .auth import ARM, GRAPH, LOG_ANALYTICS
from .useragent import BROWSER_USER_AGENT

GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
SEG = r"[^/]+"
SENTINEL_BASE = (
    rf"/subscriptions/{GUID}/resourceGroups/{SEG}/providers/Microsoft\.OperationalInsights"
    rf"/workspaces/{SEG}/providers/Microsoft\.SecurityInsights/incidents"
)


@dataclass(frozen=True)
class Route:
    method: str
    resource: str
    pattern: re.Pattern
    name: str


def _r(method: str, resource: str, pattern: str, name: str) -> Route:
    return Route(method, resource, re.compile(rf"^{pattern}/?$", re.IGNORECASE), name)


ALLOWED_ROUTES: tuple[Route, ...] = (
    # Microsoft Defender XDR advanced hunting (Graph). Query-only API.
    _r("POST", GRAPH, r"/v1\.0/security/runHuntingQuery", "graph.hunting.run"),
    # Defender XDR / unified incidents & alerts (Graph)
    _r("GET", GRAPH, r"/v1\.0/security/incidents", "graph.incidents.list"),
    _r("GET", GRAPH, rf"/v1\.0/security/incidents/{SEG}", "graph.incidents.get"),
    _r("GET", GRAPH, r"/v1\.0/security/alerts_v2", "graph.alerts.list"),
    _r("GET", GRAPH, rf"/v1\.0/security/alerts_v2/{SEG}", "graph.alerts.get"),
    # Log Analytics query API (query-only; control commands are not supported by it)
    _r("POST", LOG_ANALYTICS, rf"/v1/workspaces/{GUID}/query", "loganalytics.query"),
    # Microsoft Sentinel incidents (ARM) - read operations only
    _r("GET", ARM, SENTINEL_BASE, "sentinel.incidents.list"),
    _r("GET", ARM, rf"{SENTINEL_BASE}/{SEG}", "sentinel.incidents.get"),
    _r("GET", ARM, rf"{SENTINEL_BASE}/{SEG}/comments", "sentinel.incidents.comments"),
    _r("POST", ARM, rf"{SENTINEL_BASE}/{SEG}/alerts", "sentinel.incidents.alerts"),
    _r("POST", ARM, rf"{SENTINEL_BASE}/{SEG}/entities", "sentinel.incidents.entities"),
)

HOST_TO_RESOURCE = {
    "graph.microsoft.com": GRAPH,
    "api.loganalytics.io": LOG_ANALYTICS,
    "management.azure.com": ARM,
}


class GatewayRefused(Exception):
    """The request is not on the read-only allow-list."""


class GatewayHTTPError(Exception):
    def __init__(self, status: int, body: str, route: str):
        super().__init__(f"{route}: HTTP {status}: {body[:2000]}")
        self.status = status
        self.body = body
        self.route = route


def match_route(method: str, url: str) -> Route:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise GatewayRefused(f"Only https is allowed: {url}")
    resource = HOST_TO_RESOURCE.get((parts.hostname or "").lower())
    if resource is None:
        raise GatewayRefused(f"Host not allowed: {parts.hostname}")
    for route in ALLOWED_ROUTES:
        if route.method == method.upper() and route.resource == resource and route.pattern.match(
            parts.path
        ):
            return route
    raise GatewayRefused(f"{method.upper()} {parts.path} is not an allowed read-only operation")


AuditFn = Callable[[str, dict], None]
TokenFn = Callable[[str], tuple[str, Any]]


class ReadOnlyGateway:
    def __init__(self, token_fn: TokenFn, audit: AuditFn, timeout: int = 180, session=None):
        self._token = token_fn
        self._audit = audit
        self._timeout = timeout
        self._session = session or requests.Session()

    def request(self, method: str, url: str, *, json_body: dict | None = None,
                params: dict | None = None) -> dict:
        try:
            route = match_route(method, url)
        except GatewayRefused as exc:
            self._audit("http.refused", {"method": method, "url": url, "reason": str(exc)})
            raise
        token, identity = self._token(route.resource)
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": BROWSER_USER_AGENT,
            "Accept": "application/json",
        }
        started = time.time()
        resp = self._session.request(
            method.upper(), url, headers=headers, json=json_body, params=params,
            timeout=self._timeout,
        )
        elapsed_ms = int((time.time() - started) * 1000)
        self._audit(
            "http.request",
            {
                "route": route.name,
                "method": method.upper(),
                "url": url,
                "params": params,
                "status": resp.status_code,
                "elapsed_ms": elapsed_ms,
                "user_agent": BROWSER_USER_AGENT,
                "ms_request_id": resp.headers.get("request-id")
                or resp.headers.get("x-ms-request-id"),
                "identity": identity.to_dict() if hasattr(identity, "to_dict") else None,
            },
        )
        if resp.status_code >= 400:
            raise GatewayHTTPError(resp.status_code, resp.text, route.name)
        return resp.json() if resp.content else {}
