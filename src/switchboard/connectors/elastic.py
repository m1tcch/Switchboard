"""Elasticsearch / Kibana connector. Ported from ElasticHarness (guard, auth, Kibana console proxy)."""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from . import elastic_guard as guard
from .base import AuthMaterial, Connector, Result, columns_of

PROXY = "/api/console/proxy"
WRITE_CLUSTER_PRIVS = ["all", "manage", "manage_security", "manage_api_key", "manage_ingest_pipelines",
                       "manage_index_templates", "manage_ilm", "manage_pipeline"]
WRITE_INDEX_PRIVS = ["all", "write", "index", "create", "create_doc", "delete", "delete_index", "manage",
                     "create_index"]
PRIV_CHECK_BODY = {"cluster": WRITE_CLUSTER_PRIVS, "index": [{"names": ["*"], "privileges": WRITE_INDEX_PRIVS}]}
LANGUAGES = ("dsl", "esql", "eql", "count")


def parse_privileges(status: int, d: Any) -> dict[str, Any]:
    if status != 200 or not isinstance(d, dict):
        return {"checked": False, "status": status, "write_capable": None}
    cluster_w = [k for k, v in d.get("cluster", {}).items() if v]
    index_w = [k for k, v in d.get("index", {}).get("*", {}).items() if v]
    return {"checked": True, "username": d.get("username"), "write_capable": bool(cluster_w or index_w),
            "cluster_write_privileges": cluster_w, "index_write_privileges_on_*": index_w}


def flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict) and v:
                out.update(flatten(v, key))
            else:
                out[key] = v
    return out


def agg_rows(aggs: dict, path: str = "") -> list[dict]:
    rows: list[dict] = []
    for name, val in (aggs or {}).items():
        if not isinstance(val, dict):
            continue
        p = f"{path}.{name}" if path else name
        if isinstance(val.get("buckets"), list):
            for b in val["buckets"]:
                row = {"agg": p, "key": b.get("key_as_string", b.get("key")), "doc_count": b.get("doc_count")}
                subs = {}
                for sk, sv in b.items():
                    if isinstance(sv, dict) and "value" in sv and "buckets" not in sv:
                        row[sk] = sv["value"]
                    elif isinstance(sv, dict) and "buckets" in sv:
                        subs[sk] = sv
                rows.append(row)
                rows.extend(agg_rows(subs, f"{p}[{row['key']}]"))
        elif "value" in val:
            rows.append({"agg": p, "value": val["value"]})
    return rows


class ElasticConnector(Connector):
    platform = "elastic"
    display = "Elastic"  # how platform errors name it; subclasses reuse this send path
    proxy_mode = "kibana"  # the mode that reaches the cluster through a console proxy with a session cookie
    auth_methods = ("api_key", "basic", "session_cookie")
    tools = {"get_document": "Fetch one document: args {index, id}"}
    languages = ("options.language = dsl (default; query is a JSON search body, options.index required), "
                 "esql (query is ES|QL starting with FROM/ROW/SHOW/TS), eql (query is EQL text, e.g. a "
                 "'sequence by host.name [...] [...]' hunt; options.index required, options.size), or count (JSON "
                 "body with 'query', options.index required). The time range is applied on options.time_field or "
                 "the connection's time field.")
    examples = (
        {"purpose": "New services installed (Windows 7045)", "options": {"language": "esql"},
         "query": 'FROM logs-* | WHERE event.code == "7045" | STATS n = COUNT(*) BY host.name, '
                  'winlog.event_data.ServiceName | SORT n DESC'},
        {"purpose": "Encoded PowerShell", "options": {"language": "dsl", "index": "logs-*"},
         "query": '{"query": {"query_string": {"query": "process.name:powershell.exe AND process.command_line:*-enc*"}}, '
                  '"size": 50}'},
        {"purpose": "Failed logons then a success from the same IP", "options": {"language": "eql", "index": "logs-*"},
         "query": 'sequence by source.ip with maxspan=10m [authentication where event.outcome == "failure"] '
                  '[authentication where event.outcome == "failure"] [authentication where event.outcome == "success"]'},
        {"purpose": "Top hosts by event volume", "options": {"language": "dsl", "index": "logs-*"},
         "query": '{"size": 0, "aggs": {"hosts": {"terms": {"field": "host.name", "size": 20}}}}'},
    )
    config_fields = (
        {"name": "url", "label": "URL", "placeholder": "https://kibana.example.com:5601",
         "help": "Elasticsearch (usually :9200) or Kibana (usually :5601)."},
        {"name": "mode", "label": "Connect through", "type": "select", "default": "elasticsearch",
         "options": [("elasticsearch", "Elasticsearch API"), ("kibana", "Kibana (console proxy, cookie sign-in)")]},
        {"name": "time_field", "label": "Time field", "default": "@timestamp"},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True},
        {"name": "ca_cert", "label": "CA bundle path (optional)", "placeholder": "/certs/elastic-ca.pem"},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 120},
        {"name": "kibana_provider_type", "label": "Kibana login provider type", "default": "basic",
         "help": "Kibana username/password sign-in only."},
        {"name": "kibana_provider_name", "label": "Kibana login provider name", "default": "basic"},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        url = (config.get("url") or "").strip().rstrip("/")
        if not re.match(r"^https?://[^\s/?#]+(/[^\s?#]*)?$", url):
            raise SwitchboardError("url must look like https://host[:port]")
        mode = config.get("mode", "elasticsearch")
        if mode not in ("elasticsearch", "kibana"):
            raise SwitchboardError("mode must be 'elasticsearch' or 'kibana'")
        return {"url": url, "mode": mode, "time_field": config.get("time_field") or "@timestamp",
                "verify_tls": bool(config.get("verify_tls", True)), "ca_cert": config.get("ca_cert") or None,
                "timeout_seconds": float(config.get("timeout_seconds", 120)),
                "kibana_provider_type": config.get("kibana_provider_type", "basic"),
                "kibana_provider_name": config.get("kibana_provider_name", "basic")}

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http"):
            raise Refused("allowlist", f"scheme {parts.scheme} not allowed")
        if parts.path.endswith(PROXY):
            if method.upper() != "POST":
                raise guard.ReadOnlyViolation("Kibana console proxy accepts POST only")
            p = params or {}
            if set(p) - {"path", "method"} or "path" not in p or "method" not in p:
                raise guard.ReadOnlyViolation("Kibana console proxy call must carry exactly path and method")
            self._check_inner(str(p["method"]), str(p["path"]), None, body)
            return "kibana.proxy"
        self._check_inner(method, parts.path + (f"?{parts.query}" if parts.query else ""), params, body)
        return "elasticsearch"

    def _check_inner(self, method: str, path: str, params: dict | None, body: Any) -> None:
        """The read-only check for a request that reaches the search cluster (directly or via the proxy)."""
        guard.check_request(method, path, params, body)

    def check_query(self, query: str, options: dict) -> None:
        lang = options.get("language", "dsl")
        if lang not in LANGUAGES:
            raise Refused("guard", f"options.language must be one of {LANGUAGES}")
        if lang == "esql":
            guard._check_esql(query or "")
            return
        if lang == "eql" and not (query or "").strip():
            raise Refused("guard", "EQL query text is required")
        try:
            guard.validate_index(options.get("index", ""))
        except guard.ReadOnlyViolation as e:
            raise Refused("guard", f"options.index: {e.reason}") from None
        if lang == "eql":
            return
        body = self._json_body(query)
        allowed = guard.SEARCH_BODY_KEYS if lang == "dsl" else guard.COUNT_BODY_KEYS
        extra = set(body) - allowed
        if extra:
            raise Refused("guard", f"body key(s) {sorted(extra)} are not permitted for {lang}")

    @staticmethod
    def _json_body(query: str) -> dict:
        if not (query or "").strip():
            return {}
        try:
            body = json.loads(query)
        except json.JSONDecodeError as e:
            raise Refused("guard", f"query must be a JSON object for this language: {e.msg}") from None
        if not isinstance(body, dict):
            raise Refused("guard", "query must be a JSON object")
        return body

    # ------------------------------------------------------------------ transport
    def _es(self, ctx, method: str, path: str, params: dict | None = None, body: Any = None) -> Any:
        cfg = ctx.connection["config"]
        if cfg["mode"] == self.proxy_mode:
            inner = f"{path}?{urlencode(params)}" if params else path
            r = ctx.http("POST", f"{cfg['url']}{PROXY}", params={"path": inner, "method": method}, json=body,
                         headers=self._proxy_headers(cfg))
        else:
            r = ctx.http(method, f"{cfg['url']}{path}", params=params, json=body)
        try:
            data = r.json()
        except ValueError:
            data = {"_non_json_body": r.text[:2000]}
        if r.status_code >= 400:
            raise SwitchboardError(f"{self.display} returned HTTP {r.status_code}: {json.dumps(data)[:1500]}")
        return data

    def _proxy_headers(self, cfg: dict) -> dict:
        return {"kbn-xsrf": "true", "x-elastic-internal-origin": "Kibana", "Origin": cfg["url"],
                "Referer": f"{cfg['url']}/app/dev_tools"}

    # ------------------------------------------------------------------ queries
    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        cfg = ctx.connection["config"]
        lang = options.get("language", "dsl")
        tf = options.get("time_field") or cfg["time_field"]
        rng = None
        if tr is not None:
            s, e = tr.iso()
            rng = {"range": {tf: {"gte": s, "lte": e, "format": "strict_date_optional_time"}}}
        if lang == "esql":
            body: dict[str, Any] = {"query": query}
            if rng:
                body["filter"] = rng
            data = self._es(ctx, "POST", "/_query", {"format": "json"}, body)
            cols = [c["name"] for c in data.get("columns", [])]
            rows = [dict(zip(cols, v)) for v in data.get("values", [])]
            return Result(cols, rows, data, {"took": data.get("took")})
        index = quote(guard.validate_index(options["index"]), safe="*,-_.:+")
        if lang == "eql":
            return self._eql(ctx, index, query, rng, tf, options)
        body = self._json_body(query)
        if rng:
            orig = body.get("query")
            body["query"] = {"bool": {"filter": [rng], **({"must": [orig]} if orig else {})}}
        if lang == "count":
            data = self._es(ctx, "POST", f"/{index}/_count", None, body)
            return Result(["count"], [{"count": data.get("count")}], data)
        data = self._es(ctx, "POST", f"/{index}/_search", None, body)
        hits = data.get("hits", {})
        rows = [{"_index": h.get("_index"), "_id": h.get("_id"), **flatten(h.get("_source") or {}),
                 **{f"fields.{k}": v for k, v in (h.get("fields") or {}).items()}} for h in hits.get("hits", [])]
        rows += agg_rows(data.get("aggregations") or {})
        return Result(columns_of(rows), rows, data, {"took": data.get("took"), "total_hits": hits.get("total")})

    def _eql(self, ctx, index: str, query: str, rng: dict | None, tf: str, options: dict) -> Result:
        body: dict[str, Any] = {"query": query, "timestamp_field": tf, "size": int(options.get("size", 100))}
        if rng:
            body["filter"] = rng
        data = self._es(ctx, "POST", f"/{index}/_eql/search", None, body)
        hits = data.get("hits", {})
        rows = [{"sequence": None, "_index": e.get("_index"), "_id": e.get("_id"), **flatten(e.get("_source") or {})}
                for e in hits.get("events", [])]
        for n, seq in enumerate(hits.get("sequences", [])):
            rows += [{"sequence": n, "join_keys": seq.get("join_keys"), "_index": e.get("_index"), "_id": e.get("_id"),
                      **flatten(e.get("_source") or {})} for e in seq.get("events", [])]
        return Result(columns_of(rows), rows, data, {"took": data.get("took"), "total_hits": hits.get("total")})

    def call_kind(self, tool: str, options: dict) -> str:
        return "search" if tool == "query" else "lookup"

    def describe(self, ctx, what: str, options: dict) -> Result:
        if what == "indices":
            data = self._es(ctx, "GET", "/_cat/indices", {"format": "json"})
            rows = data if isinstance(data, list) else []
            return Result(columns_of(rows), rows, data)
        if what == "fields":
            index = quote(guard.validate_index(options.get("index", "")), safe="*,-_.:+")
            data = self._es(ctx, "GET", f"/{index}/_field_caps", {"fields": options.get("fields", "*")})
            rows = [{"field": f, "type": t, "searchable": c.get("searchable"), "aggregatable": c.get("aggregatable")}
                    for f, types in sorted((data.get("fields") or {}).items()) for t, c in types.items()]
            return Result(["field", "type", "searchable", "aggregatable"], rows, data)
        if what == "data_streams":
            data = self._es(ctx, "GET", "/_data_stream")
            rows = [{"name": d.get("name"), "timestamp_field": (d.get("timestamp_field") or {}).get("name"),
                     "indices": len(d.get("indices") or []), "status": d.get("status")}
                    for d in data.get("data_streams", [])]
            return Result(columns_of(rows), rows, data)
        raise SwitchboardError("describe accepts 'indices', 'data_streams' or 'fields' (options.index required) "
                               "for Elastic.")

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        if tool != "get_document":
            raise SwitchboardError(f"Elastic has no lookup {tool!r}; available: {sorted(self.tools)}")
        index = quote(guard.validate_index(args.get("index", "")), safe="*,-_.:+")
        doc_id = quote(str(args.get("id", "")), safe="")
        if not doc_id:
            raise SwitchboardError("get_document needs args.id")
        data = self._es(ctx, "GET", f"/{index}/_doc/{doc_id}")
        row = {"_index": data.get("_index"), "_id": data.get("_id"), "found": data.get("found"),
               **flatten(data.get("_source") or {})}
        return Result(columns_of([row]), [row], data)

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        return {
            "api_key": [{"name": "encoded", "label": "Encoded API key", "secret": True},
                        {"name": "key_id", "label": "or: key id", "secret": False},
                        {"name": "api_key", "label": "and key secret", "secret": True}],
            "basic": [{"name": "username", "label": "Username", "secret": False},
                      {"name": "password", "label": "Password", "secret": True},
                      {"name": "store_password", "label": "Keep password if token service is unavailable (yes/no)",
                       "secret": False}],
            "session_cookie": [{"name": "value", "label": "Session cookie value", "secret": True},
                               {"name": "cookie_name", "label": "Cookie name (default sid)", "secret": False}],
        }.get(method, [])

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        t = cred.get("type")
        if t == "apikey":
            return AuthMaterial({"Authorization": f"ApiKey {cred['value']}"})
        if t == "bearer":
            return AuthMaterial({"Authorization": f"Bearer {cred['access_token']}"})
        if t == "basic":
            tok = base64.b64encode(f"{cred['username']}:{cred['password']}".encode()).decode()
            return AuthMaterial({"Authorization": f"Basic {tok}"})
        if t == "cookie":
            return AuthMaterial({"Cookie": f"{cred.get('cookie_name', 'sid')}={cred['value']}"})
        raise AuthRequired(f"Unknown {self.display} credential type {t!r}; sign in again.")

    def _auth_post(self, cfg: dict, path: str, body: dict, http, basic: tuple[str, str] | None = None):
        """Login-flow requests only (token grant / Kibana login)."""
        if ("POST", path) not in guard.AUTH_ONLY:
            raise guard.ReadOnlyViolation(f"{path} is not an auth endpoint")
        headers: dict[str, str] = {}
        if basic:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        if cfg["mode"] == "kibana":
            headers.update(self._proxy_headers(cfg))
            url = (f"{cfg['url']}{path}" if path.startswith("/internal/")
                   else f"{cfg['url']}{PROXY}?{urlencode({'path': path, 'method': 'POST'})}")
        else:
            url = f"{cfg['url']}{path}"
        return http.post(url, json=body, headers=headers)

    @staticmethod
    def _bearer(d: dict) -> dict:
        return {"type": "bearer", "access_token": d["access_token"], "refresh_token": d.get("refresh_token"),
                "expires_at": int(time.time()) + int(d.get("expires_in", 1200))}

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        cfg = connection["config"]
        if method == "api_key":
            enc = (inputs.get("encoded") or "").strip()
            if not enc:
                if not (inputs.get("key_id") and inputs.get("api_key")):
                    raise SwitchboardError("Provide the encoded API key, or both key id and key secret.")
                enc = base64.b64encode(f"{inputs['key_id']}:{inputs['api_key']}".encode()).decode()
            return {"type": "apikey", "value": enc}
        if method == "session_cookie":
            if cfg["mode"] != "kibana":
                raise SwitchboardError("Session-cookie sign-in needs a Kibana-mode connection.")
            if not (inputs.get("value") or "").strip():
                raise SwitchboardError("Paste the session cookie value.")
            return {"type": "cookie", "cookie_name": (inputs.get("cookie_name") or "sid").strip(),
                    "value": inputs["value"].strip(), "obtained_at": int(time.time())}
        if method == "basic":
            user, pw = inputs.get("username") or "", inputs.get("password") or ""
            if not user or not pw:
                raise SwitchboardError("Username and password are required.")
            if cfg["mode"] == "kibana":
                body = {"providerType": cfg["kibana_provider_type"], "providerName": cfg["kibana_provider_name"],
                        "currentURL": f"{cfg['url']}/login", "params": {"username": user, "password": pw}}
                r = self._auth_post(cfg, "/internal/security/login", body, http)
                if r.status_code not in (200, 204):
                    raise SwitchboardError(f"Kibana login failed (HTTP {r.status_code}).")
                if not r.cookies:
                    raise SwitchboardError("Kibana login returned no session cookie.")
                name = "sid" if "sid" in r.cookies else next(iter(r.cookies.keys()))
                return {"type": "cookie", "cookie_name": name, "value": r.cookies[name], "username": user,
                        "obtained_at": int(time.time())}
            r = self._auth_post(cfg, "/_security/oauth2/token",
                                {"grant_type": "password", "username": user, "password": pw}, http, (user, pw))
            if r.status_code == 200:
                return {**self._bearer(r.json()), "username": user}
            if r.status_code == 401:
                raise SwitchboardError("Username/password rejected (401).")
            if str(inputs.get("store_password", "")).lower() not in ("yes", "true", "1", "on"):
                raise SwitchboardError(f"Token service unavailable for this user (HTTP {r.status_code}). Tick "
                                       "'keep password' to use Basic auth, or use an API key (recommended).")
            return {"type": "basic", "username": user, "password": pw}
        raise SwitchboardError(f"Unknown sign-in method {method!r}")

    def refresh(self, cred: dict, connection: dict, http) -> dict | None:
        if cred.get("type") != "bearer" or not cred.get("refresh_token"):
            return None
        try:
            r = self._auth_post(connection["config"], "/_security/oauth2/token",
                                {"grant_type": "refresh_token", "refresh_token": cred["refresh_token"]}, http)
        except Exception:
            return None
        return {**self._bearer(r.json()), "username": cred.get("username")} if r.status_code == 200 else None

    def probe(self, ctx) -> dict:
        who = self._es(ctx, "GET", "/_security/_authenticate")
        cfg = ctx.connection["config"]
        if cfg["mode"] == "kibana":
            r = ctx.http("POST", f"{cfg['url']}{PROXY}",
                         params={"path": "/_security/user/_has_privileges", "method": "POST"},
                         json=PRIV_CHECK_BODY, headers=self._proxy_headers(cfg))
        else:
            r = ctx.http("POST", f"{cfg['url']}/_security/user/_has_privileges", json=PRIV_CHECK_BODY)
        try:
            pr = parse_privileges(r.status_code, r.json())
        except ValueError:
            pr = {"checked": False, "status": r.status_code, "write_capable": None}
        return {"write_capable": pr["write_capable"], "identity": who.get("username"),
                "detail": {"roles": who.get("roles"), "authentication_type": who.get("authentication_type"),
                           "privileges": pr}}


REGISTRY["elastic"] = ElasticConnector()
