"""Wazuh: alert and event hunting on the Wazuh indexer, plus read-only lookups on the Wazuh server API.

- Indexer (OpenSearch, :9200), directly with a username/password, or through the Wazuh dashboard's Dev Tools
  console proxy with the dashboard session cookie (security_authentication). Query DSL, count and PPL.
- Server API (:55000, optional): agents, per-agent inventory (Wazuh 4.x syscollector), SCA, FIM, rules, MITRE.
  GET only. Its JWT (15 minutes by default) is minted from the API user's password and cached in the secret.
  Wazuh 5 moved inventory to the indexer (wazuh-states-inventory-*), where DSL/PPL reach it.

Built from the Wazuh 4.14 API spec and OpenSearch 2.19 docs; not yet run against a live Wazuh.
"""

from __future__ import annotations

import base64
import re
import time
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx

from .. import caller
from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from . import elastic_guard as guard
from .base import Result, columns_of, AuthMaterial
from .elastic import ElasticConnector, flatten

TOKEN_TRANSPORT = None  # tests swap in a mock transport
DEFAULT_INDEX = "wazuh-alerts-*"
LANGUAGES = ("dsl", "count", "ppl")
_AGENT = r"\d{3,6}"
_NAME = r"[A-Za-z0-9_.-]{1,128}"
INVENTORY = ("hardware", "hotfixes", "netaddr", "netiface", "netproto", "os", "packages", "ports", "processes",
             "users", "groups", "services", "browser_extensions")
API_PARAMS = frozenset({"limit", "offset", "select", "sort", "search", "q", "status", "level", "file", "result",
                        "group", "distinct", "agents_list", "os.platform", "name", "pid", "type"})
# every server API route is a GET; anything not listed (active response, restarts, agent keys, ...) is refused
API_ROUTES = [(re.compile(p), n) for p, n in [
    (r"/", "api.info"),
    (r"/agents", "agents.list"),
    (r"/agents/summary(/status|/os)?", "agents.summary"),
    (rf"/syscollector/{_AGENT}/({'|'.join(INVENTORY)})", "syscollector.get"),
    (rf"/sca/{_AGENT}", "sca.list"),
    (rf"/sca/{_AGENT}/checks/{_NAME}", "sca.checks"),
    (rf"/syscheck/{_AGENT}(/last_scan)?", "syscheck.get"),
    (rf"/rootcheck/{_AGENT}(/last_scan)?", "rootcheck.get"),
    (r"/rules(/groups)?", "rules.list"),
    (r"/mitre/(techniques|tactics|groups|software|mitigations)", "mitre.list"),
    (r"/security/users/me(/policies)?", "security.me"),
    (r"/manager/info", "manager.info"),
]]
# actions that change agents or the manager; allowed in the API user's policies means the credential can write
WRITE_ACTIONS = ("active-response:command", "agent:delete", "agent:restart", "agent:upgrade", "agent:create",
                 "syscheck:run", "rootcheck:run", "manager:restart", "manager:update_config", "rules:update",
                 "security:update", "security:create", "security:delete")
PPL_BLOCKED = ("ad", "kmeans", "ml", "join", "lookup", "append", "appendcols", "subquery")
_STRINGS = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`[^`]*`")
FIELD_NAME = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_@.\-]*")  # the time field is pasted into a backtick-quoted where


def _check_ppl(query: str) -> None:
    q = (query or "").strip()
    for s in _STRINGS.finditer(q):  # the lexer may honour \` or `` inside a name; the stripper above would not
        if s.group().startswith("`") and ("\\" in s.group() or q[s.end():s.end() + 1] == "`"):
            raise Refused("guard", "PPL field names in backticks may not contain a backslash or doubled backticks")
    bare = _STRINGS.sub("''", q)
    if "[" in bare or "]" in bare:
        raise Refused("guard", "PPL subsearches ([ ... ]) are not allowed: they escape the time range")
    segments = [s.strip() for s in bare.split("|")]
    m = re.fullmatch(r"(?:search\s+)?source\s*=\s*(\S+)(\s.*)?", segments[0], re.I | re.S)
    if not m:
        raise Refused("guard", "PPL must start with source=<index> (or search source=<index>)")
    try:
        guard.validate_index(m.group(1))
    except guard.ReadOnlyViolation as e:
        raise Refused("guard", f"PPL source: {e.reason}") from None
    for seg in segments[1:]:
        cmd = seg.split(None, 1)[0].lower() if seg else ""
        if cmd in PPL_BLOCKED:
            raise Refused("guard", f"PPL command {cmd!r} is not allowed (ML jobs and cross-index joins)")


def _with_time(query: str, tf: str, start: str, end: str) -> str:
    """Insert a where on the time field right after the source command."""
    fmt = lambda s: s.replace("T", " ").replace("Z", "")[:19]
    head, sep, rest = query.strip().partition("|")
    where = f"where `{tf}` >= '{fmt(start)}' and `{tf}` <= '{fmt(end)}'"
    return f"{head.strip()} | {where}" + (f" | {rest.strip()}" if sep else "")


class WazuhConnector(ElasticConnector):
    platform = "wazuh"
    display = "Wazuh indexer"
    proxy_mode = "dashboard"
    auth_methods = ("basic", "session_cookie")
    tools = {
        "get_document": "Fetch one indexer document: args {index, id}",
        "list_agents": "Agents from the server API: args {status?, q?, search?, limit?, offset?}",
        "agent_inventory": f"Wazuh 4.x inventory of one agent: args {{agent_id, kind: {'|'.join(INVENTORY)}, "
                           "search?, limit?}}",
        "sca": "SCA policies of an agent: args {agent_id}; with policy_id: its checks (result?: failed|passed)",
        "fim": "File integrity (syscheck) entries of an agent: args {agent_id, file?, search?, limit?}",
        "list_rules": "Detection rules: args {search?, level?, group?, limit?}",
        "mitre": "MITRE ATT&CK data: args {kind: techniques|tactics|groups|software|mitigations, search?}",
    }
    languages = ("options.language = dsl (default; query is an OpenSearch JSON search body), count, or ppl (Piped "
                 "Processing Language: source=<index> | where ... | stats ...). options.index defaults to "
                 f"{DEFAULT_INDEX} (alerts); wazuh-archives-* holds all events if archiving is on, "
                 "wazuh-states-inventory-*-* the Wazuh 5 inventory. The time range is applied on 'timestamp'.")
    examples = (
        {"purpose": "Top rules fired", "options": {"language": "ppl"},
         "query": "source=wazuh-alerts-* | stats count() as n by rule.id, rule.description | sort - n | head 25"},
        {"purpose": "High-severity alerts (level 10+)", "options": {"language": "dsl"},
         "query": '{"query": {"range": {"rule.level": {"gte": 10}}}, "sort": [{"timestamp": "desc"}], "size": 100}'},
        {"purpose": "Alerts mapped to a MITRE technique", "options": {"language": "dsl"},
         "query": '{"query": {"terms": {"rule.mitre.id": ["T1059.001", "T1078"]}}, "size": 100}'},
        {"purpose": "File integrity changes on an agent", "options": {"language": "ppl"},
         "query": "source=wazuh-alerts-* | where agent.name = 'dc01' and rule.groups = 'syscheck' "
                  "| fields timestamp, syscheck.path, syscheck.event, syscheck.sha256_after"},
    )
    config_fields = (
        {"name": "url", "label": "Indexer or dashboard URL", "placeholder": "https://wazuh-indexer.example.com:9200",
         "help": "The Wazuh indexer (usually :9200), or the Wazuh dashboard for cookie sign-in."},
        {"name": "mode", "label": "Connect through", "type": "select", "default": "indexer",
         "options": [("indexer", "Wazuh indexer API"), ("dashboard", "Wazuh dashboard (Dev Tools proxy, cookie sign-in)")]},
        {"name": "api_url", "label": "Server API URL (optional)", "placeholder": "https://wazuh-manager.example.com:55000",
         "help": "For agent, inventory, SCA, FIM and rule lookups. Needs the API user's credentials at sign-in."},
        {"name": "time_field", "label": "Time field", "default": "timestamp"},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True,
         "help": "Wazuh installs often use a self-signed certificate: prefer a CA bundle path over turning this off."},
        {"name": "ca_cert", "label": "CA bundle path (optional)", "placeholder": "/certs/wazuh-root-ca.pem"},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 120},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        url = (config.get("url") or "").strip().rstrip("/")
        if not re.match(r"^https?://[^\s/?#]+(/[^\s?#]*)?$", url):
            raise SwitchboardError("url must look like https://host[:port]")
        mode = config.get("mode") or "indexer"
        if mode not in ("indexer", "dashboard"):
            raise SwitchboardError("mode must be 'indexer' or 'dashboard'")
        if mode == "dashboard" and urlsplit(url).port == 9200:
            raise SwitchboardError("Port 9200 is the Wazuh indexer: set Connect through to 'Wazuh indexer API', or "
                                   "give the Wazuh dashboard URL (usually https://host without a port) for dashboard mode.")
        api = (config.get("api_url") or "").strip().rstrip("/") or None
        if api and not re.match(r"^https://[^\s/?#]+$", api):
            raise SwitchboardError("api_url must look like https://host:55000")
        return {"url": url, "mode": mode, "api_url": api, "time_field": config.get("time_field") or "timestamp",
                "verify_tls": bool(config.get("verify_tls", True)), "ca_cert": config.get("ca_cert") or None,
                "timeout_seconds": float(config.get("timeout_seconds", 120))}

    def base_hosts(self, config: dict) -> set[str]:
        return {urlsplit(u).hostname.lower() for u in (config.get("url"), config.get("api_url")) if u}

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        path = parts.path.rstrip("/") or "/"
        # the API listens on 55000 by default; behind a proxy, its paths never look like indexer calls (/x/_search)
        if parts.port == 55000 or (path != "/" and any(rx.fullmatch(path) for rx, _ in API_ROUTES)) \
                or ".." in unquote(path):
            return self._check_api(method, parts, params)
        return super().check_http(method, url, params, body)

    @staticmethod
    def _check_api(method: str, parts, params: dict | None) -> str:
        if parts.scheme != "https":
            raise Refused("allowlist", "the Wazuh server API is reached over https only")
        if parts.query or any(unquote(s) in (".", "..") for s in parts.path.split("/")):
            raise Refused("allowlist", f"unexpected path {parts.path}")
        if method.upper() != "GET":
            raise Refused("allowlist", f"{method.upper()} {parts.path}: only GET is allowed on the Wazuh server API")
        extra = set(params or {}) - API_PARAMS
        if extra:
            raise Refused("allowlist", f"query parameter(s) {sorted(extra)} not allowed on {parts.path}")
        for rx, name in API_ROUTES:
            if rx.fullmatch(parts.path.rstrip("/") or "/"):
                return "wazuh.api"
        raise Refused("allowlist", f"GET {parts.path} is not an allowed read-only Wazuh API call")

    def _check_inner(self, method: str, path: str, params: dict | None, body: Any) -> None:
        p = path.split("?", 1)[0]
        if p == "/_plugins/_security/authinfo" and method.upper() == "GET":
            return
        if p == "/_plugins/_ppl":
            if method.upper() != "POST" or not isinstance(body, dict) or set(body) != {"query"}:
                raise guard.ReadOnlyViolation("PPL calls are POST with a body of exactly {query}")
            _check_ppl(str(body["query"]))
            return
        guard.check_request(method, path, params, body)

    def check_query(self, query: str, options: dict) -> None:
        lang = options.get("language", "dsl")
        if lang not in LANGUAGES:
            raise Refused("guard", f"options.language must be one of {LANGUAGES} for Wazuh")
        if lang == "ppl":
            _check_ppl(query)
            tf = options.get("time_field")
            if tf is not None and not FIELD_NAME.fullmatch(str(tf)):
                raise Refused("guard", "options.time_field must be a plain field name (letters, digits, _ @ . -)")
            return
        super().check_query(query, {"index": DEFAULT_INDEX, **options})

    # ------------------------------------------------------------------ queries
    def _proxy_headers(self, cfg: dict) -> dict:
        return {"osd-xsrf": "true", "Origin": cfg["url"], "Referer": f"{cfg['url']}/app/dev_tools#/console"}

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        opts = {"index": DEFAULT_INDEX, **options}
        if opts.get("language") != "ppl":
            return super().run_query(ctx, query, tr, opts)
        tf = opts.get("time_field") or ctx.connection["config"]["time_field"]
        if tr is not None:
            query = _with_time(query, tf, *tr.iso())
        data = self._es(ctx, "POST", "/_plugins/_ppl", None, {"query": query})
        cols = [c["name"] for c in data.get("schema", [])]
        rows = [dict(zip(cols, r)) for r in data.get("datarows", [])]
        return Result(cols, rows, data, {"total": data.get("total")})

    def describe(self, ctx, what: str, options: dict) -> Result:
        if what == "fields":
            return super().describe(ctx, what, {"index": DEFAULT_INDEX, **options})
        if what == "data_streams":
            raise SwitchboardError("Wazuh indexes are plain daily indices: describe 'indices' lists them.")
        return super().describe(ctx, what, options)

    # ------------------------------------------------------------------ server API lookups
    def _api(self, ctx, path: str, params: dict | None = None) -> Result:
        cfg = ctx.connection["config"]
        if not cfg.get("api_url"):
            raise SwitchboardError("This connection has no Wazuh server API URL; add one to use lookups other "
                                   "than get_document, or query the indexer.")
        clean = {k: v for k, v in (params or {}).items() if v is not None and k in API_PARAMS}
        r = ctx.http("GET", f"{cfg['api_url']}{path}", params=clean or None, resource="wazuh_api")
        try:
            data = r.json()
        except ValueError:
            data = {"_non_json_body": r.text[:2000]}
        if r.status_code == 404 and path.startswith("/syscollector"):
            raise SwitchboardError("The server API has no syscollector here (Wazuh 5 moved inventory to the "
                                   "indexer): query the wazuh-states-inventory-* indices instead.")
        if r.status_code >= 400 or (isinstance(data, dict) and data.get("error") not in (None, 0)):
            raise SwitchboardError(f"Wazuh API returned HTTP {r.status_code}: {str(data)[:1500]}")
        d = data.get("data") if isinstance(data, dict) else None
        items = d.get("affected_items") if isinstance(d, dict) and "affected_items" in d else ([d] if d else [])
        rows = [flatten(i) if isinstance(i, dict) else {"value": i} for i in items]
        return Result(columns_of(rows), rows, data, {"total": (d or {}).get("total_affected_items")})

    @staticmethod
    def _agent_id(args: dict) -> str:
        aid = str(args.get("agent_id", "")).strip()
        if not re.fullmatch(_AGENT, aid):
            raise SwitchboardError("agent_id must be a Wazuh agent id such as 001")
        return aid

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        q = {k: args.get(k) for k in ("search", "limit", "offset", "q", "sort", "select")}
        if tool == "get_document":
            return super().lookup(ctx, tool, args)
        if tool == "list_agents":
            return self._api(ctx, "/agents", {**q, "status": args.get("status")})
        if tool == "agent_inventory":
            kind = args.get("kind")
            if kind not in INVENTORY:
                raise SwitchboardError(f"kind must be one of {INVENTORY}")
            return self._api(ctx, f"/syscollector/{self._agent_id(args)}/{kind}", q)
        if tool == "sca":
            aid = self._agent_id(args)
            pol = args.get("policy_id")
            if pol is None:
                return self._api(ctx, f"/sca/{aid}", q)
            if not re.fullmatch(_NAME, str(pol)):
                raise SwitchboardError("policy_id must be a policy id such as cis_win11_enterprise")
            return self._api(ctx, f"/sca/{aid}/checks/{pol}", {**q, "result": args.get("result")})
        if tool == "fim":
            return self._api(ctx, f"/syscheck/{self._agent_id(args)}", {**q, "file": args.get("file")})
        if tool == "list_rules":
            return self._api(ctx, "/rules", {**q, "level": args.get("level"), "group": args.get("group")})
        if tool == "mitre":
            kind = args.get("kind", "techniques")
            if kind not in ("techniques", "tactics", "groups", "software", "mitigations"):
                raise SwitchboardError("kind must be techniques, tactics, groups, software or mitigations")
            return self._api(ctx, f"/mitre/{kind}", q)
        raise SwitchboardError(f"Wazuh has no lookup {tool!r}; available: {sorted(self.tools)}")

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        api = [{"name": "api_username", "label": "Server API user (optional, for lookups)", "secret": False},
               {"name": "api_password", "label": "Server API password", "secret": True}]
        if method == "session_cookie":
            return [{"name": "value", "label": "Dashboard session cookie value", "secret": True},
                    {"name": "cookie_name", "label": "Cookie name (default security_authentication)", "secret": False},
                    *api]
        return [{"name": "username", "label": "Indexer / dashboard username", "secret": False},
                {"name": "password", "label": "Password", "secret": True}, *api]

    def _mint(self, cred: dict, connection: dict) -> dict:
        """A fresh server API token from the API user's password (POST /security/user/authenticate)."""
        cfg = connection["config"]
        if not cfg.get("api_url"):
            raise SwitchboardError("This connection has no Wazuh server API URL.")
        if not (cred.get("api_username") and cred.get("api_password")):
            raise SwitchboardError("No Wazuh server API credentials: add the API user at sign-in to use lookups.")
        basic = base64.b64encode(f"{cred['api_username']}:{cred['api_password']}".encode()).decode()
        headers = {**caller.headers(connection.get("caller")), "Authorization": f"Basic {basic}"}
        try:
            with httpx.Client(transport=TOKEN_TRANSPORT, verify=cfg.get("ca_cert") or cfg.get("verify_tls", True),
                              timeout=30) as c:
                r = c.post(f"{cfg['api_url']}/security/user/authenticate", headers=headers)
        except httpx.HTTPError as e:
            raise SwitchboardError(f"Could not reach the Wazuh server API: {type(e).__name__}") from None
        try:
            token = r.json()["data"]["token"]
        except (ValueError, KeyError, TypeError):
            raise AuthRequired(f"Wazuh server API sign-in failed (HTTP {r.status_code}).") from None
        return {**cred, "api_token": token, "api_expires_at": time.time() + 840}  # default lifetime is 900 s

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        if resource != "wazuh_api":
            return super().auth(cred, connection, resource)
        updated = None
        if not cred.get("api_token") or float(cred.get("api_expires_at") or 0) < time.time() + 60:
            cred = updated = self._mint(cred, connection)
        return AuthMaterial({"Authorization": f"Bearer {cred['api_token']}"}, updated_secret=updated)

    def refresh(self, cred: dict, connection: dict, http) -> dict | None:
        if not cred.get("api_token"):
            return None  # an indexer 401: the indexer password or cookie is wrong
        try:
            return self._mint(cred, connection)
        except SwitchboardError:
            return None

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        cfg = connection["config"]
        api = {k: (inputs.get(k) or "").strip() for k in ("api_username", "api_password") if inputs.get(k)}
        if method == "session_cookie":
            if cfg["mode"] != "dashboard":
                raise SwitchboardError("Session-cookie sign-in needs a dashboard-mode connection.")
            if not (inputs.get("value") or "").strip():
                raise SwitchboardError("Paste the session cookie value.")
            cred = {"type": "cookie", "cookie_name": (inputs.get("cookie_name") or "security_authentication").strip(),
                    "value": inputs["value"].strip(), "obtained_at": int(time.time()), **api}
        elif method == "basic":
            user, pw = inputs.get("username") or "", inputs.get("password") or ""
            if not user or not pw:
                raise SwitchboardError("Username and password are required.")
            if cfg["mode"] == "dashboard":
                r = http.post(f"{cfg['url']}/auth/login", json={"username": user, "password": pw},
                              headers=self._proxy_headers(cfg))
                if r.status_code != 200:
                    raise SwitchboardError(f"Wazuh dashboard login failed (HTTP {r.status_code}).")
                name = "security_authentication"
                if name not in r.cookies:
                    if not r.cookies:
                        raise SwitchboardError("The dashboard login returned no session cookie.")
                    name = next(iter(r.cookies.keys()))
                cred = {"type": "cookie", "cookie_name": name, "value": r.cookies[name], "username": user,
                        "obtained_at": int(time.time()), **api}
            else:  # OpenSearch has no token grant: the password is kept, encrypted, and sent as Basic auth
                cred = {"type": "basic", "username": user, "password": pw, **api}
        else:
            raise SwitchboardError(f"Unknown sign-in method {method!r}")
        if api and cfg.get("api_url"):
            cred = self._mint(cred, connection)  # proves the API user works now
        return cred

    def probe(self, ctx) -> dict:
        who = self._es(ctx, "GET", "/_plugins/_security/authinfo")
        roles = list(who.get("roles") or []) + list(who.get("backend_roles") or [])
        write = True if any(r in ("all_access", "admin") for r in roles) else None
        detail: dict = {"roles": who.get("roles"), "backend_roles": who.get("backend_roles")}
        cred = (ctx.repo.get_credential(ctx.connection["id"]) or {}).get("secret") or {}
        if ctx.connection["config"].get("api_url") and cred.get("api_username"):
            try:
                pol = self._api(ctx, "/security/users/me/policies").rows[0]  # flattened: "action.resource": effect
                allowed = sorted({k.split(".", 1)[0] for k, v in pol.items()
                                  if v == "allow" and k.split(".", 1)[0] in WRITE_ACTIONS})
                detail["api_write_actions_allowed"] = allowed
                if allowed:
                    write = True
            except SwitchboardError as e:
                detail["api_policies"] = str(e)[:200]
        return {"write_capable": write, "identity": who.get("user_name"), "detail": detail}


REGISTRY["wazuh"] = WazuhConnector()
