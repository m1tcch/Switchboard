"""The connector protocol. One subclass per platform."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from ..util import Refused, SwitchboardError


class Route:
    def __init__(self, method: str, host: str, path: str, name: str):
        self.method = method.upper()
        self.host = re.compile(host, re.IGNORECASE)
        self.path = re.compile(path, re.IGNORECASE)
        self.name = name

    def matches(self, method: str, host: str, path: str) -> bool:
        return (method.upper() == self.method and self.host.fullmatch(host) is not None
                and self.path.fullmatch(path.rstrip("/") or "/") is not None)


@dataclass
class Result:
    columns: list[str]
    rows: list[dict]
    raw: Any
    stats: dict = field(default_factory=dict)


@dataclass
class AuthMaterial:
    headers: dict
    cookies: dict = field(default_factory=dict)
    cert: tuple | None = None
    updated_secret: dict | None = None  # refreshed tokens the gateway must persist


def columns_of(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    seen: set[str] = set()
    for r in rows:
        for k in r:
            if k not in seen:
                seen.add(k)
                cols.append(k)
    return cols


class Connector:
    platform: str = ""
    auth_methods: tuple[str, ...] = ()
    routes: tuple[Route, ...] = ()
    tools: dict[str, str] = {}
    languages: str = ""  # one line for the agent: what `query` accepts
    examples: tuple[dict, ...] = ()  # hunting starters shown in status: {purpose, query, options?}
    # setup form: {name, label, type: text|number|bool|select, options: [(value, label)], default, placeholder, help}
    config_fields: tuple[dict, ...] = ()

    # --- configuration
    def validate_config(self, config: dict) -> dict:
        return config

    def base_hosts(self, config: dict) -> set[str]:
        url = config.get("url")
        return {urlsplit(url).hostname.lower()} if url else set()

    def instance_key(self, config: dict) -> str | None:
        """Which customer platform this reaches. Connections with the same key share one concurrency and rate limit,
        across cases. None: the connection keeps its own limit (a shared SaaS host whose tenant isn't in the config)."""
        hosts = self.base_hosts(config)
        return f"{self.platform}:{','.join(sorted(hosts))}" if hosts else None

    # --- query side
    def check_query(self, query: str, options: dict) -> None:
        pass

    def call_kind(self, tool: str, options: dict) -> str:
        return "search" if tool == "query" else "lookup"

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        return False

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        raise SwitchboardError(f"{self.platform} does not support queries.")

    def describe(self, ctx, what: str, options: dict) -> Result:
        raise SwitchboardError(f"{self.platform} has nothing to describe for {what!r}.")

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        raise SwitchboardError(f"{self.platform} has no lookup tool {tool!r}.")

    # --- auth side
    def sign_in_fields(self, method: str) -> list[dict]:
        return []

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        raise SwitchboardError(f"{self.platform} cannot authenticate.")

    def refresh(self, cred: dict, connection: dict, http) -> dict | None:
        """Called once after a 401. Return a new secret to retry with, or None."""
        return None

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        raise SwitchboardError(f"{self.platform} sign-in method {method!r} is not available.")

    def complete_sign_in(self, connection: dict, pending: dict, http) -> dict:
        raise SwitchboardError("Nothing to complete.")

    def probe(self, ctx) -> dict:
        return {"write_capable": None, "identity": None, "detail": "no probe for this platform"}

    # --- read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        host = (parts.hostname or "").lower()
        # httpx drops dot segments before sending, so the path checked would not be the path sent
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        for r in self.routes:
            if r.matches(method, host, parts.path):
                return r.name
        raise Refused("allowlist", f"{method.upper()} {parts.path} is not an allowed read-only operation")
