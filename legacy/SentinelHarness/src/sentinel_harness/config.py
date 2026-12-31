"""Harness configuration: tenant profiles, workspaces and policy."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, asdict
from pathlib import Path

ALLOWED_AUTH_MODES = {"browser", "broker", "device_code", "azure_cli"}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Workspace:
    name: str
    workspace_id: str
    subscription_id: str = ""
    resource_group: str = ""
    workspace_name: str = ""

    @property
    def has_arm(self) -> bool:
        return bool(self.subscription_id and self.resource_group and self.workspace_name)


@dataclass(frozen=True)
class Tenant:
    name: str
    tenant_id: str
    client_id: str = ""  # empty = no app registration (shared first-party client / az)
    auth_mode: str = "browser"
    login_hint: str = ""
    workspaces: dict[str, Workspace] = field(default_factory=dict)

    @property
    def uses_dedicated_app(self) -> bool:
        """True when the analyst configured their own app registration, whose
        permissions they control (so strict token-scope checking is meaningful)."""
        return bool(self.client_id) and self.auth_mode != "azure_cli"

    def workspace(self, alias: str | None) -> Workspace:
        if not self.workspaces:
            raise ConfigError(f"Tenant '{self.name}' has no workspaces configured.")
        if alias is None:
            return next(iter(self.workspaces.values()))
        if alias not in self.workspaces:
            raise ConfigError(
                f"Unknown workspace '{alias}'. Configured: {', '.join(self.workspaces)}"
            )
        return self.workspaces[alias]

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d: dict) -> "Tenant":
        ws = {k: Workspace(**v) for k, v in d.get("workspaces", {}).items()}
        return Tenant(
            name=d["name"],
            tenant_id=d["tenant_id"],
            client_id=d["client_id"],
            auth_mode=d.get("auth_mode", "browser"),
            login_hint=d.get("login_hint", ""),
            workspaces=ws,
        )


@dataclass(frozen=True)
class Policy:
    max_rows_returned: int = 100
    default_timespan: str = "P7D"
    require_approved_hypothesis_for_queries: bool = False
    strict_token_scopes: bool = True
    http_timeout: int = 180


@dataclass(frozen=True)
class Config:
    home: Path
    tenants: dict[str, Tenant]
    policy: Policy

    def tenant(self, name: str) -> Tenant:
        if name not in self.tenants:
            raise ConfigError(
                f"Unknown tenant '{name}'. Configured: {', '.join(self.tenants) or '(none)'}"
            )
        return self.tenants[name]


def harness_home() -> Path:
    env = os.environ.get("SENTINEL_HARNESS_HOME")
    if env:
        return Path(env).resolve()
    # Walk up from cwd looking for the harness root (has config.toml or pyproject).
    cur = Path.cwd().resolve()
    for p in [cur, *cur.parents]:
        if (p / "config.toml").exists() or (p / "config.example.toml").exists():
            return p
    return cur


def load_config(home: Path | None = None) -> Config:
    home = home or harness_home()
    path = home / "config.toml"
    if not path.exists():
        raise ConfigError(
            f"No config.toml in {home}. Copy config.example.toml to config.toml and fill it in."
        )
    with path.open("rb") as fh:
        raw = tomllib.load(fh)

    tenants: dict[str, Tenant] = {}
    for tname, t in raw.get("tenants", {}).items():
        if not t.get("tenant_id"):
            raise ConfigError(f"tenants.{tname}.tenant_id is required")
        mode = t.get("auth_mode", "browser")
        if mode not in ALLOWED_AUTH_MODES:
            raise ConfigError(
                f"tenants.{tname}.auth_mode must be one of {sorted(ALLOWED_AUTH_MODES)}"
            )
        ws = {}
        for alias, w in t.get("workspaces", {}).items():
            if not w.get("workspace_id"):
                raise ConfigError(f"tenants.{tname}.workspaces.{alias}.workspace_id is required")
            ws[alias] = Workspace(
                name=alias,
                workspace_id=w["workspace_id"],
                subscription_id=w.get("subscription_id", ""),
                resource_group=w.get("resource_group", ""),
                workspace_name=w.get("workspace_name", ""),
            )
        tenants[tname] = Tenant(
            name=tname,
            tenant_id=t["tenant_id"],
            client_id=t.get("client_id", ""),
            auth_mode=mode,
            login_hint=t.get("login_hint", ""),
            workspaces=ws,
        )

    p = raw.get("policy", {})
    policy = Policy(
        max_rows_returned=int(p.get("max_rows_returned", 100)),
        default_timespan=str(p.get("default_timespan", "P7D")),
        require_approved_hypothesis_for_queries=bool(
            p.get("require_approved_hypothesis_for_queries", False)
        ),
        strict_token_scopes=bool(p.get("strict_token_scopes", True)),
        http_timeout=int(p.get("http_timeout", 180)),
    )
    return Config(home=home, tenants=tenants, policy=policy)
