"""Delegated (on-behalf-of-the-analyst) authentication.

The analyst signs in interactively with their own org account (SSO / MFA /
Conditional Access all apply) via `sentinel-harness login`. The resulting token
cache is persisted (DPAPI-encrypted on Windows) and the MCP server only ever
acquires tokens *silently* from it: it can never prompt, and if the session has
expired every call fails until the analyst signs in again.

Sign-in uses one of:
  * the analyst's own app registration (dedicated), where only read scopes are
    requested and any extra scope in a token is refused; or
  * a Microsoft first-party public client / the analyst's `az login` session,
    for guest tenants where no app can be registered. There the consented scope
    set is Microsoft's, not ours, so a token may be broader than read-only; that
    is logged as a warning and read-only is guaranteed instead by the gateway
    allow-list (gateway.py) and the analyst's Azure RBAC (Sentinel Reader).
Tokens are always checked for tenant match, delegated-vs-app-only, and forbidden
scopes before use.
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from azure.identity import (
    AuthenticationRecord,
    AuthenticationRequiredError,
    AzureCliCredential,
    DeviceCodeCredential,
    InteractiveBrowserCredential,
    TokenCachePersistenceOptions,
)

from .config import Tenant
from .useragent import ForceUserAgentPolicy

GRAPH = "https://graph.microsoft.com"
LOG_ANALYTICS = "https://api.loganalytics.io"
ARM = "https://management.azure.com"
RESOURCES = (GRAPH, LOG_ANALYTICS, ARM)

# Microsoft's own public client, consented in virtually every tenant (home and
# guest). Used when the analyst cannot register an app: the harness rides the
# same first-party client `az login` uses. No app registration is created.
AZURE_CLI_PUBLIC_CLIENT = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

# Explicit, read-only scopes requested per resource when the analyst owns a
# dedicated app registration (then we can keep the request minimal).
DEDICATED_SCOPES: dict[str, list[str]] = {
    GRAPH: [
        f"{GRAPH}/ThreatHunting.Read.All",
        f"{GRAPH}/SecurityIncident.Read.All",
        f"{GRAPH}/SecurityAlert.Read.All",
    ],
    LOG_ANALYTICS: [f"{LOG_ANALYTICS}/Data.Read"],
    ARM: [f"{ARM}/user_impersonation"],
}


def scopes_for(resource: str, dedicated: bool) -> list[str]:
    """Dedicated app: request only the read scopes. Shared first-party client /
    Azure CLI: we don't control its consent, so request the resource default and
    rely on the gateway allow-list + the analyst's RBAC for read-only."""
    if dedicated:
        return DEDICATED_SCOPES[resource]
    return [f"{resource}/.default"]

# Scopes we tolerate seeing in an access token's `scp` claim, per resource.
# Anything else (e.g. *.ReadWrite.*, SentinelPlatform.DelegatedAccess) => refuse.
ALLOWED_TOKEN_SCOPES: dict[str, set[str]] = {
    GRAPH: {
        "ThreatHunting.Read.All",
        "SecurityIncident.Read.All",
        "SecurityAlert.Read.All",
        "User.Read",
        "openid",
        "profile",
        "email",
        "offline_access",
    },
    LOG_ANALYTICS: {"Data.Read"},
    # ARM only exposes user_impersonation; what it can do is bounded by Azure RBAC
    # (Microsoft Sentinel Reader) and by the harness's HTTP allow-list.
    ARM: {"user_impersonation"},
}

# Never acceptable, even if someone adds it to the allow-list above by mistake.
FORBIDDEN_SCOPES = {"SentinelPlatform.DelegatedAccess"}

CACHE_NAME = "sentinel-harness"


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    upn: str
    oid: str
    tid: str
    name: str
    app_id: str

    def to_dict(self) -> dict:
        return {
            "upn": self.upn,
            "oid": self.oid,
            "tid": self.tid,
            "name": self.name,
            "app_id": self.app_id,
        }


def decode_claims(token: str) -> dict:
    """Decode a JWT payload WITHOUT verifying it (for logging/policy checks only;
    the resource server performs the real validation)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception as exc:  # pragma: no cover - malformed token
        raise AuthError(f"Could not decode access token: {exc}") from exc


def identity_from_claims(claims: dict) -> Identity:
    return Identity(
        upn=claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name", ""),
        oid=claims.get("oid", ""),
        tid=claims.get("tid", ""),
        name=claims.get("name", ""),
        app_id=claims.get("appid") or claims.get("azp", ""),
    )


def check_token_policy(resource: str, claims: dict, tenant: Tenant, strict: bool) -> list[str]:
    """Validate an access token's claims. Returns a list of non-fatal warnings
    (e.g. scopes that are broader than needed, when strict checking does not apply
    because the app is not one the analyst controls)."""
    warnings: list[str] = []
    if claims.get("tid") and claims["tid"].lower() != tenant.tenant_id.lower():
        raise AuthError(
            f"Token tenant {claims['tid']} does not match configured tenant {tenant.tenant_id}."
        )
    if "roles" in claims and "scp" not in claims:
        raise AuthError("App-only (application permission) token refused: delegated access only.")
    scopes = set((claims.get("scp") or "").split())
    if not scopes:
        raise AuthError("Token carries no delegated scopes; refusing.")
    bad = scopes & FORBIDDEN_SCOPES
    if bad:
        raise AuthError(f"Token carries forbidden scope(s) {sorted(bad)}; refusing.")
    extra = scopes - ALLOWED_TOKEN_SCOPES[resource]
    if extra:
        # strict is only enforceable when the analyst owns the app registration and
        # can trim its permissions. With a shared first-party client / Azure CLI the
        # consented set is Microsoft's, not the analyst's, so this is a logged
        # warning: read-only is then guaranteed by the gateway allow-list + RBAC.
        if strict:
            raise AuthError(
                f"Token for {resource} carries non-read-only scope(s) {sorted(extra)}. "
                "Remove them from the app registration (or set strict_token_scopes=false "
                "if you accept the risk)."
            )
        warnings.append(
            f"{resource}: token carries scope(s) beyond the read-only set {sorted(extra)}; "
            "read-only is enforced by the gateway allow-list and your Azure RBAC, not the token."
        )
    return warnings


def _record_path(home: Path, tenant: Tenant) -> Path:
    return home / ".harness" / "auth" / f"{tenant.name}.json"


def effective_client_id(tenant: Tenant) -> str:
    """The app the harness signs in through. The analyst's own registration if
    configured, otherwise Microsoft's first-party public client (no registration)."""
    return tenant.client_id or AZURE_CLI_PUBLIC_CLIENT


def _common_kwargs(tenant: Tenant) -> dict:
    return dict(
        tenant_id=tenant.tenant_id,
        client_id=effective_client_id(tenant),
        cache_persistence_options=TokenCachePersistenceOptions(name=CACHE_NAME),
        # Token-endpoint calls made by azure-identity use the same browser UA.
        _per_retry_policies=[ForceUserAgentPolicy()],
    )


def build_credential(home: Path, tenant: Tenant, interactive: bool):
    if tenant.auth_mode == "azure_cli":
        # Ride the analyst's existing `az login` session. No app registration, no
        # token cache of our own: tokens come from the Azure CLI (which they
        # refresh with `sentinel-harness login` / `az login`).
        return AzureCliCredential(
            tenant_id=tenant.tenant_id, process_timeout=120
        )

    kwargs = _common_kwargs(tenant)
    rec_path = _record_path(home, tenant)
    if rec_path.exists():
        kwargs["authentication_record"] = AuthenticationRecord.deserialize(
            rec_path.read_text(encoding="utf-8")
        )
    elif not interactive:
        raise AuthError(
            f"Not signed in to tenant '{tenant.name}'. The analyst must run: "
            f"sentinel-harness login --tenant {tenant.name}"
        )
    kwargs["disable_automatic_authentication"] = not interactive

    if tenant.auth_mode == "broker":
        try:
            from azure.identity.broker import InteractiveBrowserBrokerCredential
        except ImportError as exc:
            raise AuthError("auth_mode=broker needs: pip install -e .[broker]") from exc
        import ctypes

        hwnd = ctypes.windll.kernel32.GetConsoleWindow() or ctypes.windll.user32.GetForegroundWindow()
        return InteractiveBrowserBrokerCredential(
            parent_window_handle=hwnd, use_default_broker_account=True, **kwargs
        )
    if tenant.auth_mode == "device_code":
        return DeviceCodeCredential(**kwargs)
    if tenant.login_hint:
        kwargs["login_hint"] = tenant.login_hint
    return InteractiveBrowserCredential(**kwargs)


def _az_login(tenant: Tenant) -> None:
    az = shutil.which("az")
    if not az:
        raise AuthError(
            "Azure CLI (`az`) not found. Install it, or use auth_mode='browser' "
            "(which signs in through the same first-party client without `az`)."
        )
    cmd = [az, "login", "--tenant", tenant.tenant_id, "--allow-no-subscriptions"]
    print(f"Launching: {' '.join(cmd)}")
    res = subprocess.run(cmd)
    if res.returncode != 0:
        raise AuthError(f"`az login` failed (exit {res.returncode}).")


def login(home: Path, tenant: Tenant) -> Identity:
    """Interactive sign-in. Run by the analyst in their own terminal."""
    dedicated = tenant.uses_dedicated_app
    if tenant.auth_mode == "azure_cli":
        _az_login(tenant)
        cred = build_credential(home, tenant, interactive=True)
    else:
        cred = build_credential(home, tenant, interactive=True)
        record = cred.authenticate(scopes=scopes_for(GRAPH, dedicated))
        rec_path = _record_path(home, tenant)
        rec_path.parent.mkdir(parents=True, exist_ok=True)
        rec_path.write_text(record.serialize(), encoding="utf-8")
    # Warm/verify the other resources (may prompt for consent once).
    ident = None
    for resource in RESOURCES:
        try:
            tok = cred.get_token(*scopes_for(resource, dedicated))
        except Exception as exc:  # a resource may be unavailable in a guest tenant
            print(f"  note: could not get a token for {resource}: {exc}")
            continue
        ident = identity_from_claims(decode_claims(tok.token))
    if ident is None:
        raise AuthError("Signed in, but could not obtain a token for any resource.")
    return ident


def logout(home: Path, tenant: Tenant) -> None:
    if tenant.auth_mode == "azure_cli":
        az = shutil.which("az")
        if az:
            subprocess.run([az, "logout"], check=False)
        return
    rec_path = _record_path(home, tenant)
    if rec_path.exists():
        rec_path.unlink()


class TokenProvider:
    """Silent-only token source used by the MCP server."""

    def __init__(self, home: Path, tenant: Tenant, strict_scopes: bool = True,
                 warn: Callable[[str], None] | None = None):
        self.home = home
        self.tenant = tenant
        # strict scope checking is only meaningful for an app the analyst controls.
        self.strict = strict_scopes and tenant.uses_dedicated_app
        self.dedicated = tenant.uses_dedicated_app
        self._warn = warn
        self._warned: set[str] = set()
        self._cred = None
        self._cache: dict[str, tuple[str, int]] = {}

    def _credential(self):
        if self._cred is None:
            self._cred = build_credential(self.home, self.tenant, interactive=False)
        return self._cred

    def token(self, resource: str) -> tuple[str, Identity]:
        cached = self._cache.get(resource)
        if cached and cached[1] - 120 > time.time():
            tok = cached[0]
        else:
            try:
                at = self._credential().get_token(*scopes_for(resource, self.dedicated))
            except AuthenticationRequiredError as exc:
                raise AuthError(
                    "Sign-in session expired or needs interaction. The analyst must run: "
                    f"sentinel-harness login --tenant {self.tenant.name}"
                ) from exc
            except Exception as exc:
                raise AuthError(
                    f"Could not acquire a token for {resource}: {exc}. "
                    f"The analyst may need to run: sentinel-harness login --tenant {self.tenant.name}"
                ) from exc
            tok = at.token
            self._cache[resource] = (tok, at.expires_on)
        claims = decode_claims(tok)
        warnings = check_token_policy(resource, claims, self.tenant, self.strict)
        for w in warnings:
            if w not in self._warned:
                self._warned.add(w)
                if self._warn:
                    self._warn(w)
        return tok, identity_from_claims(claims)
