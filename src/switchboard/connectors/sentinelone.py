"""SentinelOne Singularity: PowerQuery through the Long Running Query (LRQ) API, and read-only console lookups.

Deep Visibility and the older PowerQuery paths (/dv/init-query, /dv/events/pq, xdr .../api/powerQuery) stop working
on standard SaaS consoles on 2027-02-15, so searches use LRQ only:
  POST /sdl/v2/api/queries -> poll GET /sdl/v2/api/queries/{id}?lastStepSeen=N (expires 30 s after the last poll)
  -> DELETE when done. The launch's X-Dataset-Query-Forward-Tag header goes back on every later call.
The same token is sent as "ApiToken <t>" on /web/api/v2.1 and as "Bearer <t>" on /sdl.
Source: the console Swagger (S-26.4.2) and LRQ notes in github.com/Sentinel-One/ai-siem, read 2027-01-01.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import unquote, urlsplit

from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, columns_of
from .elastic import flatten
from .sentinel import decode_claims

POLL_SECONDS = 1.0  # LRQ drops a query 30 s after the last poll
API = "/web/api/v2.1"
_QID = r"[A-Za-z0-9_.:-]{1,200}"
LIST_PARAMS = {"limit", "cursor", "skipCount", "sortBy", "sortOrder", "accountIds", "siteIds", "ids", "query",
               "createdAt__gt", "createdAt__gte", "createdAt__lt", "createdAt__lte", "updatedAt__gte", "countOnly"}
LOOKUPS = {"threats": LIST_PARAMS | {"agentIds", "incidentStatuses", "analystVerdicts", "classifications"},
           "agents": LIST_PARAMS | {"uuids", "computerName__contains", "isActive", "infected", "osTypes"},
           "alerts": LIST_PARAMS | {"severity", "incidentStatus"},
           "activities": LIST_PARAMS | {"activityTypes", "threatIds", "agentIds"}}
PATHS = {"threats": "/threats", "agents": "/agents", "alerts": "/cloud-detection/alerts", "activities": "/activities"}
LAUNCH_KEYS = {"queryType", "tenant", "accountIds", "startTime", "endTime", "queryPriority", "pq"}
# (method, path regex, route name, allowed query params, allowed body keys or None for no body)
ROUTES = [
    ("POST", re.compile(r"/sdl/v2/api/queries"), "lrq.launch", set(), LAUNCH_KEYS),
    ("GET", re.compile(rf"/sdl/v2/api/queries/{_QID}"), "lrq.poll", {"lastStepSeen"}, None),
    ("DELETE", re.compile(rf"/sdl/v2/api/queries/{_QID}"), "lrq.finish", set(), None),
    ("GET", re.compile(rf"{API}/user"), "user", set(), None),
    *[("GET", re.compile(rf"{API}{PATHS[k]}"), k, v, None) for k, v in LOOKUPS.items()],
]
_SAVE = re.compile(r"\bsavelookup\b", re.IGNORECASE)


def _errors(data: Any) -> str:
    if isinstance(data, dict):
        errs = data.get("errors")
        if errs:
            return "; ".join(str(e.get("detail") or e.get("title") or e) if isinstance(e, dict) else str(e)
                             for e in errs)[:1500]
        if data.get("message"):
            return str(data["message"])[:1500]
    return str(data)[:1500]


class SentinelOneConnector(Connector):
    platform = "sentinelone"
    auth_methods = ("api_token", "console_login")
    tools = {k: f"{k.capitalize()} from the console: args {{filter params such as createdAt__gte, query, "
                f"accountIds, siteIds, ...; limit? 1-5000, default 100}}" for k in LOOKUPS}
    languages = ("PowerQuery over the Singularity Data Lake, e.g. dataSource.name='SentinelOne' "
                 "event.type='Process Creation' src.process.cmdline contains:anycase '-enc' "
                 "| columns endpoint.name, src.process.cmdline | limit 100. Start EDR searches with "
                 "dataSource.name='SentinelOne'; filter sites with site.id='...' in the query. | savelookup is refused.")
    examples = (
        {"purpose": "Encoded PowerShell", "query": "dataSource.name='SentinelOne' event.type='Process Creation' "
                                                   "src.process.cmdline contains:anycase '-enc' "
                                                   "| columns event.time, endpoint.name, src.process.cmdline"},
        {"purpose": "Processes per host for a hash", "query": "dataSource.name='SentinelOne' tgt.file.sha256='<hash>' "
                                                              "| group n=count() by endpoint.name"},
        {"purpose": "DNS lookups for a domain", "query": "dataSource.name='SentinelOne' event.type='DNS Resolved' "
                                                         "event.dns.request contains 'evil.example' "
                                                         "| group n=count() by endpoint.name, event.dns.request"},
        {"purpose": "Logons to an endpoint", "query": "dataSource.name='SentinelOne' event.type='Login' "
                                                      "endpoint.name='dc01' | columns event.time, event.login.userName, "
                                                      "event.login.type, src.endpoint.ip.address"},
    )
    config_fields = (
        {"name": "url", "label": "Console URL", "placeholder": "https://acme.sentinelone.net"},
        {"name": "account_ids", "label": "Account ids for searches (optional, comma-separated)",
         "placeholder": "1234567890123456789",
         "help": "Searches run over these accounts. Leave blank to search the whole tenant (needs a tenant-level "
                 "token)."},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 120},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        url = (config.get("url") or "").strip().rstrip("/")
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?", url):
            raise SwitchboardError("url must look like https://acme.sentinelone.net")
        raw = config.get("account_ids") or []
        ids = [x.strip() for x in (raw.split(",") if isinstance(raw, str) else raw) if str(x).strip()]
        if any(not re.fullmatch(r"\d{1,30}", str(x)) for x in ids):
            raise SwitchboardError("account_ids must be numeric account ids, separated by commas")
        return {"url": url, "account_ids": [str(x) for x in ids],
                "timeout_seconds": float(config.get("timeout_seconds") or 120)}

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        if parts.query:
            raise Refused("allowlist", "query strings must be passed as checked parameters, not in the URL")
        for m, rx, name, allowed_params, allowed_body in ROUTES:
            if m != method.upper() or not rx.fullmatch(parts.path):
                continue
            extra = set(params or {}) - allowed_params
            if extra:
                raise Refused("allowlist", f"parameter(s) {sorted(extra)} are not allowed on {name}")
            if allowed_body is None:
                if body is not None:
                    raise Refused("allowlist", f"{name} takes no body")
            elif not isinstance(body, dict) or set(body) - allowed_body:
                raise Refused("allowlist", f"{name} accepts only body keys {sorted(allowed_body)}")
            if name == "lrq.launch":
                pq = body.get("pq")
                if body.get("queryType") != "PQ" or not isinstance(pq, dict) or set(pq) - {"query", "resultType"}:
                    raise Refused("allowlist", "only PowerQuery launches are allowed")
                self.check_query(str(pq.get("query") or ""), {})
            return name
        raise Refused("allowlist", f"{method.upper()} {parts.path} is not an allowed read-only operation")

    def check_query(self, query: str, options: dict) -> None:
        if not (query or "").strip():
            raise Refused("guard", "the query is empty")
        if len(query) > 50_000:
            raise Refused("guard", "the query is longer than 50,000 characters")
        if options:
            raise Refused("guard", f"option(s) {sorted(options)} are not supported for SentinelOne")
        bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", query)
        if _SAVE.search(bare):
            raise Refused("guard", "| savelookup writes a table in the customer's Data Lake")

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", query or "")
        head = bare.split("|", 1)[0]
        return not re.search(r"[=<>]|\bcontains\b|\bin\s*\(|\bmatches\b", head, re.IGNORECASE)

    # ------------------------------------------------------------------ calls
    def _call(self, ctx, method: str, path: str, params: dict | None = None, json: Any = None,
              headers: dict | None = None):
        r = ctx.http(method, f"{ctx.connection['config']['url']}{path}", params=params, json=json, headers=headers,
                     resource="sdl" if path.startswith("/sdl/") else None)
        try:
            data = r.json() if r.content else {}
        except ValueError:
            data = {"message": r.text[:500]}
        if r.status_code >= 400:
            raise SwitchboardError(f"SentinelOne returned HTTP {r.status_code}: {_errors(data)}")
        return data, r

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        cfg = ctx.connection["config"]
        start, end = tr.iso()
        scope = {"tenant": False, "accountIds": cfg["account_ids"]} if cfg["account_ids"] else {"tenant": True}
        data, r = self._call(ctx, "POST", "/sdl/v2/api/queries", json={
            "queryType": "PQ", **scope, "startTime": start, "endTime": end, "queryPriority": "LOW",
            "pq": {"query": query, "resultType": "TABLE"}})
        qid = data.get("id")
        if not qid or not re.fullmatch(_QID, str(qid)):
            raise SwitchboardError(f"SentinelOne did not return a query id: {_errors(data)}")
        tag = r.headers.get("x-dataset-query-forward-tag")
        h = {"X-Dataset-Query-Forward-Tag": tag} if tag else None
        try:
            while not (data.get("stepsTotal") or 0) or (data.get("stepsCompleted") or 0) < data["stepsTotal"]:
                ctx.sleep(POLL_SECONDS)
                data, _ = self._call(ctx, "GET", f"/sdl/v2/api/queries/{qid}",
                                     {"lastStepSeen": int(data.get("stepsCompleted") or 0)}, headers=h)
        finally:
            try:  # LRQ asks callers to always finish the query
                self._call(ctx, "DELETE", f"/sdl/v2/api/queries/{qid}", headers=h)
            except SwitchboardError:
                pass
        res = data.get("data") or {}
        cols = [c.get("name") if isinstance(c, dict) else str(c) for c in res.get("columns") or []]
        rows = [dict(zip(cols, v)) for v in res.get("values") or []]
        return Result(cols, rows, {"query": qid, "matchCount": res.get("matchCount")},
                      {"match_count": res.get("matchCount"), "rows": len(rows)})

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        if tool not in LOOKUPS:
            raise SwitchboardError(f"SentinelOne has no lookup {tool!r}; available: {sorted(LOOKUPS)}")
        args = dict(args or {})
        extra = set(args) - LOOKUPS[tool] - {"limit"} | ({"cursor"} & set(args))
        if extra:
            raise SwitchboardError(f"{tool} accepts {sorted(LOOKUPS[tool] - {'cursor'})}; not {sorted(extra)}")
        want = args.pop("limit", 100)
        if not isinstance(want, int) or isinstance(want, bool) or not 1 <= want <= 5000:
            raise SwitchboardError("limit must be a whole number from 1 to 5000")
        if any(not isinstance(v, (str, int, bool)) or len(str(v)) > 4000 for v in args.values()):
            raise SwitchboardError("lookup arguments must be text, numbers or true/false")
        allowed = ctx.connection["config"].get("account_ids") or []
        if allowed:  # a tenant or MSSP token sees every customer: keep lookups to this connection's accounts
            asked = [a.strip() for a in str(args.get("accountIds", "")).split(",") if a.strip()]
            outside = [a for a in asked if a not in allowed]
            if outside:
                raise SwitchboardError(f"accountIds {', '.join(outside)} are outside this connection's accounts "
                                       f"({', '.join(allowed)})")
            args["accountIds"] = ",".join(asked or allowed)
        rows: list[dict] = []
        cursor = None
        while len(rows) < want:
            data, _ = self._call(ctx, "GET", f"{API}{PATHS[tool]}",
                                 {**args, "limit": min(1000, want - len(rows)), **({"cursor": cursor} if cursor else {})})
            rows += [flatten(x) for x in data.get("data") or []]
            cursor = (data.get("pagination") or {}).get("nextCursor")
            if not cursor:
                break
        return Result(columns_of(rows), rows[:want], {"more": bool(cursor)})

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        if method == "console_login":
            return [{"name": "username", "label": "Console user (email)", "secret": False},
                    {"name": "password", "label": "Password (accounts with 2FA need an API token instead)",
                     "secret": True}]
        return [{"name": "token", "label": "API token (console: your user or a service user, Actions, "
                                           "Generate API token; a Viewer role is enough)", "secret": True}]

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        if cred.get("expires_at") and float(cred["expires_at"]) < time.time() + 60:
            raise AuthRequired("The SentinelOne token has expired; sign in again in the Switchboard UI.")
        tok = cred["value"]
        if resource == "sdl":
            return AuthMaterial({"Authorization": f"Bearer {tok}"})
        # shortcut: console-login tokens sent as "Token <t>" is unverified against a live console; API tokens are not
        return AuthMaterial({"Authorization": f"{'Token' if cred.get('type') == 'login_token' else 'ApiToken'} {tok}"})

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        if method == "api_token":
            tok = (inputs.get("token") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,4096}", tok):
                raise SwitchboardError("That doesn't look like a SentinelOne API token.")
            cred = {"type": "api_token", "value": tok}
        elif method == "console_login":
            user, pw = (inputs.get("username") or "").strip(), inputs.get("password") or ""
            if not user or not pw:
                raise SwitchboardError("Username and password are required.")
            r = http.post(f"{connection['config']['url']}{API}/users/login", json={"username": user, "password": pw})
            tok = ((r.json() if r.content else {}).get("data") or {}).get("token") if r.status_code == 200 else None
            if not tok:
                raise SwitchboardError(f"SentinelOne console login failed (HTTP {r.status_code}).")
            cred = {"type": "login_token", "value": tok, "username": user}
        else:
            raise SwitchboardError(f"Unknown sign-in method {method!r}")
        exp = decode_claims(cred["value"]).get("exp") if cred["value"].count(".") == 2 else None
        return {**cred, **({"expires_at": float(exp)} if exp else {})}

    def probe(self, ctx) -> dict:
        data, _ = self._call(ctx, "GET", f"{API}/user")
        d = data.get("data") or {}
        roles = [r.get("roleName") or r.get("name") for r in d.get("scopeRoles") or [] if isinstance(r, dict)]
        roles = [r for r in roles if r] or ([d["lowestRole"]] if d.get("lowestRole") else [])
        write = None if not roles else any("viewer" not in r.lower() for r in roles)
        return {"write_capable": write, "identity": d.get("email") or d.get("fullName"),
                "detail": f"roles: {', '.join(roles) or 'unknown'}. Switchboard only sends reads and PowerQuery "
                          "searches; a Viewer role is enough."}


REGISTRY["sentinelone"] = SentinelOneConnector()
