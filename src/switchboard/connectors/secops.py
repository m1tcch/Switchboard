"""Google Security Operations (SecOps, formerly Chronicle): UDM search, read-only.

Two APIs, picked per connection:
- chronicle: the current Chronicle API, GET {region}-chronicle.googleapis.com/v1/{instance}:udmSearch
  (scope cloud-platform; IAM permission chronicle.events.udmSearch).
- backstory: the legacy Search API, GET [{region}-]backstory.googleapis.com/v1/events:udmSearch
  (scope chronicle-backstory; Google discontinues it on 20 July 2027; windows up to 90 days).

Google access tokens are minted here (service-account JWT or a gcloud user refresh token) and cached in the
stored credential; the token endpoint is outside the platform allow-list, like Sentinel's Microsoft sign-in.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .. import caller
from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, columns_of
from .elastic import flatten

TOKEN_URL = "https://oauth2.googleapis.com/token"
TOKEN_TRANSPORT = None  # tests swap in a mock transport
SCOPES = {"chronicle": "https://www.googleapis.com/auth/cloud-platform",
          "backstory": "https://www.googleapis.com/auth/chronicle-backstory"}
MAX_LIMIT = 10_000  # both APIs cap a UDM search at 10,000 events
LEGACY_MAX_DAYS = 90
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_REGION = re.compile(r"^[a-z0-9-]{2,40}$")
_SEG = r"[^/:?#]+"
_INST = rf"/v1(?:alpha|beta)?/projects/{_SEG}/locations/{_SEG}/instances/{_SEG}"
# (path regex, route name, allowed query parameters); every route is a GET
ROUTES = [
    (re.compile(rf"{_INST}:udmSearch"), "udm_search", {"query", "timeRange.startTime", "timeRange.endTime", "limit"}),
    (re.compile(rf"{_INST}/rules"), "rules.list", {"pageSize", "pageToken", "view", "filter"}),
    (re.compile(rf"{_INST}/rules/{_SEG}"), "rules.get", {"view"}),
    (re.compile(r"/v1/events:udmSearch"), "legacy.udm_search",
     {"query", "time_range.start_time", "time_range.end_time", "limit"}),
]


def check_window(cfg: dict, tr) -> None:
    if cfg["api"] == "backstory" and (tr.end - tr.start).total_seconds() > LEGACY_MAX_DAYS * 86400:
        raise Refused("time_range", f"the legacy SecOps search API allows at most {LEGACY_MAX_DAYS} days per search")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt(key: dict, scope: str) -> str:
    now = int(time.time())
    head = {"alg": "RS256", "typ": "JWT", "kid": key.get("private_key_id")}
    claims = {"iss": key["client_email"], "scope": scope, "aud": TOKEN_URL, "iat": now, "exp": now + 3600}
    msg = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    pk = serialization.load_pem_private_key(key["private_key"].encode(), password=None)
    return f"{msg}.{_b64(pk.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


def _stat_value(v: Any) -> Any:
    """A stats cell is {"value": {"stringVal": ...}} (or int64Val, doubleVal, ...); lists come as {"list": ...}."""
    if not isinstance(v, dict):
        return v
    inner = v.get("value", v)
    if isinstance(inner, dict):
        if "list" in v:
            return [_stat_value({"value": x}) for x in (v["list"].get("values") or [])]
        for x in inner.values():
            return x
    return inner


def _error(r: httpx.Response) -> str:
    try:
        e = r.json().get("error")
        return (e.get("message") or e.get("status") or json.dumps(e))[:1500] if isinstance(e, dict) else r.text[:1500]
    except (ValueError, AttributeError):
        return r.text[:1500]


class SecOpsConnector(Connector):
    platform = "secops"
    auth_methods = ("service_account", "user_adc", "access_token")
    languages = ("UDM search (YARA-L 2.0 search syntax), e.g. metadata.event_type = \"USER_LOGIN\" and "
                 "principal.user.userid = \"alice\"; statistical searches with match:/outcome: return aggregated "
                 "rows. Set the time with time_from/time_to. options.limit: 1-10000 events (default 10000). "
                 "Raw-text searches with no field comparison need the analyst's approval.")
    examples = (
        {"purpose": "Logons for a user", "query": 'metadata.event_type = "USER_LOGIN" and target.user.userid = "alice"'},
        {"purpose": "Processes launched with an encoded command",
         "query": 'metadata.event_type = "PROCESS_LAUNCH" and target.process.command_line = /-enc/ nocase'},
        {"purpose": "Connections to an IP", "query": 'metadata.event_type = "NETWORK_CONNECTION" and target.ip = "203.0.113.7"'},
        {"purpose": "Logon counts per host (statistics)",
         "query": 'metadata.event_type = "USER_LOGIN"\nmatch:\n  principal.hostname\noutcome:\n  $logons = count(metadata.id)'},
    )
    config_fields = (
        {"name": "api", "label": "API", "type": "select", "default": "chronicle",
         "options": [("chronicle", "Chronicle API (current)"),
                     ("backstory", "Legacy Search API (Backstory, discontinued July 2027)")]},
        {"name": "region", "label": "Region", "default": "us", "placeholder": "us, eu, europe-west2, ...",
         "help": "Chronicle API: the instance location (host {region}-chronicle.googleapis.com). Legacy API: "
                 "us for backstory.googleapis.com, else the regional prefix (europe, asia-southeast1, ...)."},
        {"name": "project_id", "label": "Google Cloud project id", "placeholder": "my-secops-project",
         "help": "Chronicle API only: the project bound to the SecOps instance."},
        {"name": "instance_id", "label": "SecOps instance (customer) id", "placeholder": "0b1c2d3e-...",
         "help": "Chronicle API only: SecOps settings, Profile, Customer ID."},
        {"name": "api_version", "label": "API version", "type": "select", "default": "v1",
         "options": [("v1", "v1"), ("v1alpha", "v1alpha")], "help": "Chronicle API only."},
        {"name": "endpoint", "label": "Endpoint host override (optional)",
         "placeholder": "europe-west2-chronicle.googleapis.com",
         "help": "Only if your region's host differs from the pattern above. Must be a googleapis.com host."},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 600,
         "help": "Google stops API UDM searches after 10 minutes."},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        api = config.get("api") or "chronicle"
        if api not in SCOPES:
            raise SwitchboardError("api must be 'chronicle' or 'backstory'")
        region = (config.get("region") or "us").strip().lower()
        if not _REGION.match(region):
            raise SwitchboardError("region must look like us, eu or europe-west2")
        endpoint = (config.get("endpoint") or "").strip().lower().removeprefix("https://").rstrip("/") or None
        if endpoint and not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.googleapis\.com", endpoint):
            raise SwitchboardError("endpoint must be a googleapis.com host name, e.g. eu-chronicle.googleapis.com")
        out = {"api": api, "region": region, "endpoint": endpoint,
               "timeout_seconds": float(config.get("timeout_seconds") or 600)}
        if api == "chronicle":
            for k in ("project_id", "instance_id"):
                v = (config.get(k) or "").strip()
                if not _ID.match(v):
                    raise SwitchboardError(f"{k} is required for the Chronicle API (letters, digits, - _ .)")
                out[k] = v
            out["api_version"] = config.get("api_version") or "v1"
            if out["api_version"] not in ("v1", "v1alpha"):
                raise SwitchboardError("api_version must be v1 or v1alpha")
        return out

    @staticmethod
    def _host(cfg: dict) -> str:
        if cfg.get("endpoint"):
            return cfg["endpoint"]
        if cfg["api"] == "chronicle":
            return f"{cfg['region']}-chronicle.googleapis.com"
        return "backstory.googleapis.com" if cfg["region"] == "us" else f"{cfg['region']}-backstory.googleapis.com"

    def base_hosts(self, config: dict) -> set[str]:
        return {self._host(config)}

    def instance_key(self, config: dict) -> str | None:
        return f"secops:{config.get('project_id')}/{config.get('instance_id')}"  # googleapis.com hosts are shared

    def _instance(self, cfg: dict) -> str:
        return (f"https://{self._host(cfg)}/{cfg['api_version']}/projects/{cfg['project_id']}/locations/"
                f"{cfg['region']}/instances/{cfg['instance_id']}")

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        if parts.query:
            raise Refused("allowlist", "query strings must be passed as checked parameters, not in the URL")
        if method.upper() == "GET" and body is None:
            for rx, name, allowed in ROUTES:
                if rx.fullmatch(parts.path):
                    extra = set(params or {}) - allowed
                    if extra:
                        raise Refused("allowlist", f"parameter(s) {sorted(extra)} are not allowed on {name}")
                    return name
        raise Refused("allowlist", f"{method.upper()} {parts.path} is not an allowed read-only operation")

    def check_query(self, query: str, options: dict) -> None:
        if not (query or "").strip():
            raise Refused("guard", "the UDM search is empty")
        if len(query) > 20_000:
            raise Refused("guard", "the UDM search is longer than 20,000 characters")
        extra = set(options or {}) - {"limit"}
        if extra:
            raise Refused("guard", f"option(s) {sorted(extra)} are not supported; only limit")
        if "limit" in (options or {}):
            lim = options["limit"]
            if not isinstance(lim, int) or isinstance(lim, bool) or not 1 <= lim <= MAX_LIMIT:
                raise Refused("guard", f"options.limit must be a whole number from 1 to {MAX_LIMIT}")

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        # no field comparison = raw-text search over every event in range, the heaviest kind on the search quota
        bare = re.sub(r'"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/', "", query or "")
        return not re.search(r"[=<>]|!=", bare)

    # ------------------------------------------------------------------ queries
    def _get(self, ctx, url: str, params: dict) -> dict:
        r = ctx.http("GET", url, params=params)
        if r.status_code == 429:
            raise SwitchboardError(f"SecOps returned HTTP 429: search quota used up ({_error(r)}); try again later")
        if r.status_code >= 400:
            raise SwitchboardError(f"SecOps returned HTTP {r.status_code}: {_error(r)}")
        try:
            return r.json()
        except ValueError:
            raise SwitchboardError(f"SecOps returned a non-JSON answer: {r.text[:300]}") from None

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        cfg = ctx.connection["config"]
        check_window(cfg, tr)
        start, end = tr.iso()
        limit = int((options or {}).get("limit") or MAX_LIMIT)
        if cfg["api"] == "chronicle":
            data = self._get(ctx, f"{self._instance(cfg)}:udmSearch",
                             {"query": query, "timeRange.startTime": start, "timeRange.endTime": end, "limit": limit})
        else:
            data = self._get(ctx, f"https://{self._host(cfg)}/v1/events:udmSearch",
                             {"query": query, "time_range.start_time": start, "time_range.end_time": end,
                              "limit": limit})
        stats = data.get("stats") if isinstance(data.get("stats"), dict) else {}
        if stats.get("results"):  # statistical search: column-oriented results
            cols = [c.get("column") for c in stats["results"]]
            vals = [c.get("values") or [] for c in stats["results"]]
            rows = [{col: _stat_value(v[i]) if i < len(v) else None for col, v in zip(cols, vals)}
                    for i in range(max(map(len, vals)))]
            return Result(cols, rows, data, {"too_many_results": bool(stats.get("tooManyResults")), "kind": "stats"})
        rows = [{"_name": e.get("name"), **flatten(e.get("udm") or {})} for e in data.get("events") or []]
        more = bool(data.get("moreDataAvailable"))
        return Result(columns_of(rows), rows, data,
                      {"more_data_available": more, "limit": limit, "kind": "events",
                       **({"note": "more events matched than the limit; narrow the search or the time range"}
                          if more else {})})

    def describe(self, ctx, what: str, options: dict) -> Result:
        cfg = ctx.connection["config"]
        if what == "rules" and cfg["api"] == "chronicle":
            rows, token = [], None
            for _ in range(20):  # 20 pages of 1000 is far more rules than any instance has
                data = self._get(ctx, f"{self._instance(cfg)}/rules",
                                 {"pageSize": 1000, **({"pageToken": token} if token else {})})
                rows += [{k: v for k, v in flatten(r).items() if k != "text"} for r in data.get("rules") or []]
                token = data.get("nextPageToken")
                if not token:
                    break
            return Result(columns_of(rows), rows, {"count": len(rows)})
        raise SwitchboardError("SecOps can describe: rules (Chronicle API connections). Use UDM search for events.")

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        if method == "service_account":
            return [{"name": "key_json", "label": "Service account key (JSON file contents)", "secret": True,
                     "multiline": True}]
        if method == "user_adc":
            return [{"name": "adc_json", "multiline": True, "secret": True,
                     "label": "Your gcloud sign-in: contents of application_default_credentials.json after "
                              "gcloud auth application-default login --scopes=openid,"
                              "https://www.googleapis.com/auth/cloud-platform"
                              " (legacy API: add https://www.googleapis.com/auth/chronicle-backstory)"}]
        return [{"name": "access_token", "label": "Access token (gcloud auth print-access-token; lasts 1 hour)",
                 "secret": True}]

    def _mint(self, cred: dict, connection: dict) -> dict:
        """A fresh access token for a service-account or gcloud-user credential."""
        scope = SCOPES[connection["config"]["api"]]
        if cred["type"] == "service_account":
            data = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": _jwt(cred["key"], scope)}
        elif cred["type"] == "authorized_user":
            data = {"grant_type": "refresh_token", "refresh_token": cred["refresh_token"],
                    "client_id": cred["client_id"], "client_secret": cred["client_secret"]}
        else:
            raise AuthRequired("The pasted access token has expired; paste a new one in the Switchboard UI.")
        ua = caller.headers(connection.get("caller"))["User-Agent"]
        try:
            with httpx.Client(transport=TOKEN_TRANSPORT, timeout=30, headers={"User-Agent": ua}) as c:
                r = c.post(TOKEN_URL, data=data)
        except httpx.HTTPError as e:
            raise SwitchboardError(f"Could not reach Google sign-in: {type(e).__name__}") from None
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code != 200 or "access_token" not in body:
            raise AuthRequired(f"Google sign-in failed: {body.get('error_description') or body.get('error') or r.status_code}")
        return {**cred, "access_token": body["access_token"], "expires_at": time.time() + int(body.get("expires_in", 3600))}

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        updated = None
        if not cred.get("access_token") or float(cred.get("expires_at") or 0) < time.time() + 120:
            cred = updated = self._mint(cred, connection)
        return AuthMaterial({"Authorization": f"Bearer {cred['access_token']}"}, updated_secret=updated)

    def refresh(self, cred: dict, connection: dict, http) -> dict | None:
        if cred.get("type") == "access_token":
            return None
        return self._mint(cred, connection)

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        if method == "access_token":
            tok = (inputs.get("access_token") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,4096}", tok):
                raise SwitchboardError("That doesn't look like a Google access token (ya29...).")
            return {"type": "access_token", "access_token": tok, "expires_at": time.time() + 3300}
        field, want = {"service_account": ("key_json", "service_account"),
                       "user_adc": ("adc_json", "authorized_user")}.get(method, (None, None))
        if field is None:
            raise SwitchboardError(f"Unknown sign-in method {method!r}")
        try:
            doc = json.loads(inputs.get(field) or "")
        except ValueError:
            raise SwitchboardError("Paste the whole JSON file; it could not be read as JSON.") from None
        if not isinstance(doc, dict) or doc.get("type") != want:
            raise SwitchboardError(f"Expected a JSON credential with \"type\": \"{want}\".")
        if want == "service_account":
            if not doc.get("client_email") or not doc.get("private_key"):
                raise SwitchboardError("The key file has no client_email or private_key.")
            cred = {"type": "service_account", "key": {k: doc[k] for k in ("client_email", "private_key",
                                                                         "private_key_id") if k in doc}}
        else:
            if not all(doc.get(k) for k in ("client_id", "client_secret", "refresh_token")):
                raise SwitchboardError("The file needs client_id, client_secret and refresh_token.")
            cred = {k: doc[k] for k in ("type", "client_id", "client_secret", "refresh_token")}
        return self._mint(cred, connection)  # proves the credential works now

    def probe(self, ctx) -> dict:
        cred = ctx.repo.get_credential(ctx.connection["id"]) if hasattr(ctx, "repo") else None
        secret = (cred or {}).get("secret") or {}
        who = (secret.get("key") or {}).get("client_email") or {"authorized_user": "gcloud user",
                                                                "access_token": "pasted token"}.get(secret.get("type"))
        return {"write_capable": None, "identity": who,
                "detail": "Google IAM roles are not checked; Switchboard only sends read-only searches. Give this "
                          "identity a viewer role (chronicle.events.udmSearch) where you can."}


REGISTRY["secops"] = SecOpsConnector()
