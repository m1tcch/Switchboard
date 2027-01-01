"""Microsoft Sentinel / Log Analytics / Defender XDR connector.

Ported from SentinelHarness (gateway allow-list, KQL guard, token policy, request shapes). Sign-in uses
MSAL: device code (delegated, as the analyst) or client credentials (service principal). The MSAL token
cache is kept in the credential secret; tokens are acquired silently and checked before use.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from typing import Any
from urllib.parse import quote

import msal
import requests

from .. import caller
from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, Route, columns_of
from .kql import check_kql

GRAPH = "https://graph.microsoft.com"
LOG_ANALYTICS = "https://api.loganalytics.io"
ARM = "https://management.azure.com"
AZURE_CLI_PUBLIC_CLIENT = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
SENTINEL_API_VERSION = "2024-03-01"
TABLES_API_VERSION = "2022-10-01"
MAX_PAGES = 10
TABLE_CACHE_SECONDS = 3600
SAFE_ID = re.compile(r"^(?!\.+$)[A-Za-z0-9._:-]{1,128}$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

DEDICATED_SCOPES: dict[str, list[str]] = {
    GRAPH: [f"{GRAPH}/ThreatHunting.Read.All", f"{GRAPH}/SecurityIncident.Read.All",
            f"{GRAPH}/SecurityAlert.Read.All"],
    LOG_ANALYTICS: [f"{LOG_ANALYTICS}/Data.Read"],
    ARM: [f"{ARM}/user_impersonation"],
}
ALLOWED_TOKEN_SCOPES: dict[str, set[str]] = {
    GRAPH: {"ThreatHunting.Read.All", "SecurityIncident.Read.All", "SecurityAlert.Read.All", "User.Read",
            "openid", "profile", "email", "offline_access"},
    LOG_ANALYTICS: {"Data.Read"},
    ARM: {"user_impersonation"},
}
ALLOWED_APP_ROLES: dict[str, set[str]] = {
    GRAPH: {"ThreatHunting.Read.All", "SecurityIncident.Read.All", "SecurityAlert.Read.All"},
    LOG_ANALYTICS: {"Data.Read"},
    ARM: set(),
}
FORBIDDEN_SCOPES = {"SentinelPlatform.DelegatedAccess"}

GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
SEG = r"[^/]+"
WS_BASE = (rf"/subscriptions/{GUID}/resourceGroups/{SEG}/providers/Microsoft\.OperationalInsights"
           rf"/workspaces/{SEG}")
SENTINEL_BASE = rf"{WS_BASE}/providers/Microsoft\.SecurityInsights/incidents"
_G, _LA, _ARM = r"graph\.microsoft\.com", r"api\.loganalytics\.io", r"management\.azure\.com"

ROUTES = (
    Route("POST", _G, r"/v1\.0/security/runHuntingQuery", "graph.hunting.run"),
    Route("GET", _G, r"/v1\.0/security/incidents", "graph.incidents.list"),
    Route("GET", _G, rf"/v1\.0/security/incidents/{SEG}", "graph.incidents.get"),
    Route("GET", _G, r"/v1\.0/security/alerts_v2", "graph.alerts.list"),
    Route("GET", _G, rf"/v1\.0/security/alerts_v2/{SEG}", "graph.alerts.get"),
    Route("POST", _LA, rf"/v1/workspaces/{GUID}/query", "loganalytics.query"),
    Route("GET", _LA, rf"/v1/workspaces/{GUID}/metadata", "loganalytics.metadata"),
    Route("GET", _ARM, SENTINEL_BASE, "sentinel.incidents.list"),
    Route("GET", _ARM, rf"{SENTINEL_BASE}/{SEG}", "sentinel.incidents.get"),
    Route("GET", _ARM, rf"{SENTINEL_BASE}/{SEG}/comments", "sentinel.incidents.comments"),
    Route("POST", _ARM, rf"{SENTINEL_BASE}/{SEG}/alerts", "sentinel.incidents.alerts"),
    Route("POST", _ARM, rf"{SENTINEL_BASE}/{SEG}/entities", "sentinel.incidents.entities"),
    Route("GET", _ARM, rf"{WS_BASE}/tables", "loganalytics.tables.list"),
)


def decode_claims(token: str) -> dict:
    """Decode a JWT payload WITHOUT verifying it (policy checks only; the resource server validates)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        raise AuthRequired("Could not decode the access token; sign in again.") from None


def check_token_policy(resource: str, claims: dict, tenant_id: str, strict: bool, allow_app_only: bool) -> list[str]:
    """Refuse wrong-tenant, forbidden and (unless allowed) app-only tokens. Returns non-fatal warnings."""
    warnings: list[str] = []
    if claims.get("tid") and claims["tid"].lower() != tenant_id.lower():
        raise AuthRequired(f"Token tenant {claims['tid']} does not match the connection's tenant {tenant_id}.")
    if "roles" in claims and "scp" not in claims:
        if not allow_app_only:
            raise AuthRequired("App-only (application permission) token refused for a delegated sign-in.")
        extra = set(claims["roles"]) - ALLOWED_APP_ROLES[resource]
        if extra:
            warnings.append(f"{resource}: app roles beyond the read-only set {sorted(extra)}; read-only is "
                            "enforced by Switchboard's allow-list and the app's RBAC.")
        return warnings
    scopes = set((claims.get("scp") or "").split())
    if not scopes:
        raise AuthRequired("Token carries no delegated scopes; refusing.")
    bad = scopes & FORBIDDEN_SCOPES
    if bad:
        raise AuthRequired(f"Token carries forbidden scope(s) {sorted(bad)}; refusing.")
    extra = scopes - ALLOWED_TOKEN_SCOPES[resource]
    if extra:
        if strict:
            raise AuthRequired(f"Token for {resource} carries non-read-only scope(s) {sorted(extra)}. Remove them "
                               "from the app registration, or turn off strict_token_scopes.")
        warnings.append(f"{resource}: token carries scope(s) beyond the read-only set {sorted(extra)}; read-only "
                        "is enforced by Switchboard's allow-list and your Azure RBAC.")
    return warnings


def _flatten_arm(item: dict) -> dict:
    row = {"name": item.get("name")}
    if "kind" in item:
        row["kind"] = item.get("kind")
    row.update(item.get("properties") or {})
    return row


class SentinelConnector(Connector):
    platform = "sentinel"
    auth_methods = ("oauth_device", "oauth_client")
    routes = ROUTES
    tools = {"list_incidents": "args {source: sentinel|defender, filter?, top?}",
             "get_incident": "args {id, source: sentinel|defender}",
             "list_alerts": "Defender alerts_v2: args {filter?, top?}"}
    languages = ("KQL. options.api = log_analytics (default, the Sentinel workspace) or hunting (Defender XDR "
                 "advanced hunting). The time range is sent as the API timespan.")
    examples = (
        {"purpose": "Sign-ins for a user, with outcome and source",
         "query": 'SigninLogs | where UserPrincipalName =~ "alice@contoso.com" | project TimeGenerated, IPAddress, '
                  'AppDisplayName, ResultType, ResultDescription, Location | order by TimeGenerated desc'},
        {"purpose": "New services installed (Windows 7045)",
         "query": "SecurityEvent | where EventID == 7045 | summarize n = count() by Computer, tostring(EventData) "
                  "| order by n desc"},
        {"purpose": "Encoded PowerShell on endpoints (Defender)", "options": {"api": "hunting"},
         "query": 'DeviceProcessEvents | where FileName =~ "powershell.exe" and ProcessCommandLine has_any '
                  '("-enc", "-EncodedCommand") | project Timestamp, DeviceName, AccountName, ProcessCommandLine'},
        {"purpose": "Which tables hold data in this window",
         "query": "union withsource=Table * | summarize n = count() by Table | order by n desc"},
    )
    config_fields = (
        {"name": "tenant_id", "label": "Tenant id", "placeholder": "00000000-0000-0000-0000-000000000000"},
        {"name": "workspace_id", "label": "Log Analytics workspace id",
         "help": "The workspace GUID (customerId). Needed for KQL against the Sentinel workspace."},
        {"name": "client_id", "label": "App registration client id (optional)",
         "help": "Leave blank to sign in with the default public client."},
        {"name": "subscription_id", "label": "Subscription id (optional)",
         "help": "With resource group and workspace name: incidents and the table list."},
        {"name": "resource_group", "label": "Resource group (optional)"},
        {"name": "workspace_name", "label": "Workspace name (optional)"},
        {"name": "strict_token_scopes", "label": "Strict token scopes", "type": "select", "default": "",
         "options": [("", "automatic (on with a client id)"), ("true", "on"), ("false", "off")]},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 180},
    )

    def __init__(self):
        self._tables: dict[int, tuple[float, dict[str, str]]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        tid = (config.get("tenant_id") or "").strip()
        if not GUID_RE.match(tid):
            raise SwitchboardError("tenant_id must be the tenant GUID.")
        out = {"tenant_id": tid, "client_id": (config.get("client_id") or "").strip() or None,
               "workspace_id": (config.get("workspace_id") or "").strip() or None,
               "subscription_id": (config.get("subscription_id") or "").strip() or None,
               "resource_group": (config.get("resource_group") or "").strip() or None,
               "workspace_name": (config.get("workspace_name") or "").strip() or None,
               "timeout_seconds": float(config.get("timeout_seconds", 180))}
        if out["workspace_id"] and not GUID_RE.match(out["workspace_id"]):
            raise SwitchboardError("workspace_id must be the Log Analytics workspace GUID (customerId).")
        if out["subscription_id"] and not GUID_RE.match(out["subscription_id"]):
            raise SwitchboardError("subscription_id must be a GUID.")
        for k in ("resource_group", "workspace_name"):
            if out[k] and not re.match(r"^[A-Za-z0-9_.()-]{1,90}$", out[k]):
                raise SwitchboardError(f"{k} has invalid characters.")
        sts = config.get("strict_token_scopes")
        out["strict_token_scopes"] = bool(out["client_id"]) if sts is None else bool(sts)
        return out

    def base_hosts(self, config: dict) -> set[str]:
        return {"graph.microsoft.com", "api.loganalytics.io", "management.azure.com"}

    def instance_key(self, config: dict) -> str | None:
        return f"sentinel:{config['workspace_id']}" if config.get("workspace_id") else None  # Microsoft hosts are shared

    @staticmethod
    def _arm_ws(cfg: dict) -> str:
        if not (cfg["subscription_id"] and cfg["resource_group"] and cfg["workspace_name"]):
            raise SwitchboardError("This needs subscription_id, resource_group and workspace_name on the connection.")
        return (f"{ARM}/subscriptions/{cfg['subscription_id']}/resourceGroups/{cfg['resource_group']}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{cfg['workspace_name']}")

    # ------------------------------------------------------------------ queries
    def check_query(self, query: str, options: dict) -> None:
        if options.get("api", "log_analytics") not in ("log_analytics", "hunting"):
            raise Refused("guard", "options.api must be log_analytics or hunting")
        check_kql(query)

    def _call(self, ctx, method: str, url: str, resource: str, **kw) -> Any:
        r = ctx.http(method, url, resource=resource, **kw)
        try:
            data = r.json()
        except ValueError:
            data = {"_non_json_body": r.text[:2000]}
        if r.status_code >= 400:
            raise SwitchboardError(f"{url.split('?')[0]} returned HTTP {r.status_code}: {json.dumps(data)[:1500]}")
        return data

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        cfg = ctx.connection["config"]
        span = "/".join(tr.iso()) if tr else None
        if options.get("api", "log_analytics") == "hunting":
            body = {"Query": query}
            if span:
                body["Timespan"] = span
            data = self._call(ctx, "POST", f"{GRAPH}/v1.0/security/runHuntingQuery", GRAPH, json=body)
            rows = data.get("results", [])
            cols = [c.get("name") for c in data.get("schema", [])] or columns_of(rows)
            return Result(cols, rows, data, {"api": "hunting"})
        if not cfg["workspace_id"]:
            raise SwitchboardError("This connection has no workspace_id for Log Analytics queries.")
        body = {"query": query}
        if span:
            body["timespan"] = span
        data = self._call(ctx, "POST", f"{LOG_ANALYTICS}/v1/workspaces/{cfg['workspace_id']}/query", LOG_ANALYTICS,
                          json=body)
        tables = data.get("tables") or []
        stats: dict[str, Any] = {"api": "log_analytics"}
        if data.get("error"):
            stats["partial_error"] = data["error"]
        if not tables:
            return Result([], [], data, stats)
        cols = [c["name"] for c in tables[0].get("columns", [])]
        return Result(cols, [dict(zip(cols, r)) for r in tables[0].get("rows", [])], data, stats)

    def _table_plans(self, ctx) -> dict[str, str]:
        cid = ctx.connection["id"]
        with self._lock:
            hit = self._tables.get(cid)
            if hit and time.monotonic() - hit[0] < TABLE_CACHE_SECONDS:
                return hit[1]
        data = self._call(ctx, "GET", f"{self._arm_ws(ctx.connection['config'])}/tables", ARM,
                          params={"api-version": TABLES_API_VERSION})
        plans = {t.get("name"): (t.get("properties") or {}).get("plan", "Analytics") for t in data.get("value", [])}
        with self._lock:
            self._tables[cid] = (time.monotonic(), plans)
        return plans

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        cfg = ctx.connection["config"]
        if options.get("api") == "hunting" or not cfg["subscription_id"]:
            return False
        plans = self._table_plans(ctx)
        return any(plan in ("Basic", "Auxiliary") and re.search(rf"\b{re.escape(name)}\b", query)
                   for name, plan in plans.items() if name)

    def describe(self, ctx, what: str, options: dict) -> Result:
        cfg = ctx.connection["config"]
        if what == "tables":
            if not cfg["workspace_id"]:
                raise SwitchboardError("This connection has no workspace_id.")
            data = self._call(ctx, "GET", f"{LOG_ANALYTICS}/v1/workspaces/{cfg['workspace_id']}/metadata", LOG_ANALYTICS)
            rows = [{k: t.get(k) for k in ("name", "timespanColumn", "description")} for t in data.get("tables", [])]
            return Result(["name", "timespanColumn", "description"], rows, data)
        if what == "table_plans":
            plans = self._table_plans(ctx)
            rows = [{"name": n, "plan": p} for n, p in sorted(plans.items())]
            return Result(["name", "plan"], rows, plans)
        raise SwitchboardError("describe accepts 'tables' or 'table_plans' for Sentinel.")

    def _paged(self, ctx, method: str, url: str, resource: str, params: dict | None, key: str = "value",
               limit: int = 1000) -> list[dict]:
        items: list[dict] = []
        pages = 0
        while url and pages < MAX_PAGES and len(items) < limit:
            res = self._call(ctx, method, url, resource, params=params)
            items.extend(res.get(key, []))
            url = res.get("@odata.nextLink") or res.get("nextLink")
            params = None
            pages += 1
        return items[:limit]

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        cfg = ctx.connection["config"]
        top = max(1, min(int(args.get("top", 50)), 1000))
        source = args.get("source", "sentinel")
        if source not in ("sentinel", "defender"):
            raise SwitchboardError("source must be 'sentinel' or 'defender'")
        if tool == "list_incidents":
            if source == "sentinel":
                params = {"api-version": SENTINEL_API_VERSION, "$top": str(min(top, 200)),
                          "$orderby": "properties/createdTimeUtc desc"}
                if args.get("filter"):
                    params["$filter"] = args["filter"]
                items = self._paged(ctx, "GET", f"{self._arm_ws(cfg)}/providers/Microsoft.SecurityInsights/incidents",
                                    ARM, params, limit=top)
                rows = [_flatten_arm(i) for i in items]
            else:
                params = {"$top": str(min(top, 50))}
                if args.get("filter"):
                    params["$filter"] = args["filter"]
                rows = self._paged(ctx, "GET", f"{GRAPH}/v1.0/security/incidents", GRAPH, params, limit=top)
            return Result(columns_of(rows), rows, rows)
        if tool == "list_alerts":
            params = {"$top": str(min(top, 2000))}
            if args.get("filter"):
                params["$filter"] = args["filter"]
            rows = self._paged(ctx, "GET", f"{GRAPH}/v1.0/security/alerts_v2", GRAPH, params, limit=top)
            return Result(columns_of(rows), rows, rows)
        if tool == "get_incident":
            iid = str(args.get("id", ""))
            if not SAFE_ID.match(iid):
                raise SwitchboardError("Invalid incident id.")
            rows: list[dict] = []
            if source == "sentinel":
                base = f"{self._arm_ws(cfg)}/providers/Microsoft.SecurityInsights/incidents/{quote(iid)}"
                p = {"api-version": SENTINEL_API_VERSION}
                rows.append({"_part": "incident", **_flatten_arm(self._call(ctx, "GET", base, ARM, params=p))})
                rows += [{"_part": "alert", **_flatten_arm(a)} for a in self._paged(ctx, "POST", f"{base}/alerts", ARM, p)]
                ents = self._call(ctx, "POST", f"{base}/entities", ARM, params=p).get("entities", [])
                rows += [{"_part": "entity", **_flatten_arm(e)} for e in ents]
                rows += [{"_part": "comment", **_flatten_arm(c)} for c in self._paged(ctx, "GET", f"{base}/comments", ARM, p)]
            else:
                inc = self._call(ctx, "GET", f"{GRAPH}/v1.0/security/incidents/{quote(iid)}", GRAPH,
                                 params={"$expand": "alerts"})
                alerts = inc.pop("alerts", []) if isinstance(inc, dict) else []
                rows = [{"_part": "incident", **inc}] + [{"_part": "alert", **a} for a in alerts]
            return Result(columns_of(rows), rows, rows)
        raise SwitchboardError(f"Sentinel has no lookup {tool!r}; available: {sorted(self.tools)}")

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        if method == "oauth_client":
            return [{"name": "client_id", "label": "Application (client) id", "secret": False},
                    {"name": "client_secret", "label": "Client secret", "secret": True}]
        return []  # device code: nothing to type here, the UI shows a code to enter at Microsoft

    @staticmethod
    def _http_session(connection: dict) -> requests.Session:
        s = requests.Session()
        s.headers["User-Agent"] = caller.headers(connection.get("caller"))["User-Agent"]
        return s

    @staticmethod
    def _authority(cfg: dict) -> str:
        return f"https://login.microsoftonline.com/{cfg['tenant_id']}"

    @staticmethod
    def _scopes(cfg: dict, resource: str, dedicated: bool) -> list[str]:
        return DEDICATED_SCOPES[resource] if dedicated else [f"{resource}/.default"]

    def _token(self, cred: dict, connection: dict, resource: str) -> tuple[str, dict | None]:
        """Acquire an access token silently. Returns (token, updated secret or None)."""
        cfg = connection["config"]
        if cred.get("type") == "msal_confidential":
            app = msal.ConfidentialClientApplication(cred["client_id"], client_credential=cred["client_secret"],
                                                     authority=self._authority(cfg),
                                                     http_client=self._http_session(connection))
            res = app.acquire_token_for_client(scopes=[f"{resource}/.default"])
            if "access_token" not in res:
                raise AuthRequired(f"Client-credential sign-in failed: {res.get('error_description', res.get('error'))}")
            return res["access_token"], None
        if cred.get("type") != "msal_public":
            raise AuthRequired("Unknown Sentinel credential; sign in again.")
        cache = msal.SerializableTokenCache()
        cache.deserialize(cred.get("cache") or "{}")
        app = msal.PublicClientApplication(cred["client_id"], authority=self._authority(cfg), token_cache=cache,
                                           http_client=self._http_session(connection))
        accounts = app.get_accounts()
        res = app.acquire_token_silent(self._scopes(cfg, resource, bool(cfg["client_id"])), account=accounts[0]) \
            if accounts else None
        if not res or "access_token" not in res:
            raise AuthRequired("The Microsoft sign-in has expired; sign in again in the Switchboard UI.")
        updated = {**cred, "cache": cache.serialize()} if cache.has_state_changed else None
        return res["access_token"], updated

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        if resource not in (GRAPH, LOG_ANALYTICS, ARM):
            raise SwitchboardError("Sentinel calls must name their resource.")
        token, updated = self._token(cred, connection, resource)
        cfg = connection["config"]
        check_token_policy(resource, decode_claims(token), cfg["tenant_id"], cfg["strict_token_scopes"],
                           allow_app_only=cred.get("type") == "msal_confidential")
        return AuthMaterial({"Authorization": f"Bearer {token}"}, updated_secret=updated)

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        cfg = connection["config"]
        if method == "oauth_client":
            cid, secret = (inputs.get("client_id") or "").strip(), inputs.get("client_secret") or ""
            if not cid or not secret:
                raise SwitchboardError("Client id and client secret are required.")
            cred = {"type": "msal_confidential", "client_id": cid, "client_secret": secret}
            self._token(cred, connection, ARM)  # validates the secret now
            return cred
        if method == "oauth_device":
            client_id = cfg["client_id"] or AZURE_CLI_PUBLIC_CLIENT
            app = msal.PublicClientApplication(client_id, authority=self._authority(cfg),
                                               http_client=self._http_session(connection))
            flow = app.initiate_device_flow(scopes=self._scopes(cfg, ARM, bool(cfg["client_id"])))
            if "user_code" not in flow:
                raise SwitchboardError(f"Could not start device sign-in: {flow.get('error_description', flow)}")
            display = {"user_code": flow["user_code"], "verification_uri": flow["verification_uri"],
                       "message": flow.get("message", "")}
            return {"pending": {**display, "expires_at": flow.get("expires_at"), "client_id": client_id,
                                "flow": flow, "display": display}}
        raise SwitchboardError(f"Unknown sign-in method {method!r}")

    def complete_sign_in(self, connection: dict, pending: dict, http) -> dict:
        cfg = connection["config"]
        cache = msal.SerializableTokenCache()
        app = msal.PublicClientApplication(pending["client_id"], authority=self._authority(cfg), token_cache=cache,
                                           http_client=self._http_session(connection))
        res = app.acquire_token_by_device_flow(pending["flow"])  # blocks until the analyst signs in or it expires
        if "access_token" not in res:
            raise SwitchboardError(f"Device sign-in did not complete: {res.get('error_description', res.get('error'))}")
        check_token_policy(ARM, decode_claims(res["access_token"]), cfg["tenant_id"], cfg["strict_token_scopes"], False)
        return {"type": "msal_public", "client_id": pending["client_id"], "cache": cache.serialize()}

    def probe(self, ctx) -> dict:
        conn = ctx.connection
        cred = ctx.repo.get_credential(conn["id"])
        if not cred:
            raise AuthRequired("No credential.")
        cfg = conn["config"]
        detail: dict[str, Any] = {}
        write = False
        identity = None
        for res in (ARM, LOG_ANALYTICS, GRAPH):
            try:
                token, updated = self._token(cred["secret"], conn, res)
                if updated:
                    ctx.repo.update_credential_secret(conn["id"], updated)
                    cred["secret"] = updated
                claims = decode_claims(token)
                warn = check_token_policy(res, claims, cfg["tenant_id"], cfg["strict_token_scopes"],
                                          cred["secret"].get("type") == "msal_confidential")
                identity = identity or claims.get("upn") or claims.get("preferred_username") or claims.get("appid")
                detail[res] = {"scopes": claims.get("scp"), "roles": claims.get("roles"), "warnings": warn}
                write = write or bool(warn)
            except AuthRequired as e:
                detail[res] = {"error": str(e)}
        return {"write_capable": True if write else None, "identity": identity,
                "detail": {**detail, "note": "ARM access is bounded by Azure RBAC; give the account Microsoft "
                                             "Sentinel Reader / Log Analytics Reader only."}}


REGISTRY["sentinel"] = SentinelConnector()
