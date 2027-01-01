"""Velociraptor: server-side VQL over data already collected, read-only. Collections stay human-driven (roadmap).

Two modes, picked per connection:
- api: the official gRPC API (Query RPC, /proto.API/Query) over mTLS with an api_client config. Free VQL, checked
  against a read-only allow-list of plugins and functions before it is sent. Give the API user only the `api` role
  (ANY_QUERY + READ_RESULTS): it cannot collect, hunt, run programs or write files.
- gui: the GUI's JSON API (/api/v1/*, grpc-gateway) with a browser-style sign-in (basic or the VelociraptorAuth SSO
  cookie). GET lookups only (clients, flows, hunts, result tables); there is no ad-hoc VQL without notebooks.
Protobuf is encoded by hand (field numbers from actions/proto/vql.proto, v0.77.6), so only grpcio is needed.
gRPC calls do not pass through the HTTP gateway; this module audits each one itself (grpc.request).
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Iterator
from urllib.parse import unquote, urlsplit

from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, columns_of
from .elastic import flatten

CHANNEL_FACTORY = None  # tests swap in an insecure channel to an in-process server
PINNED_NAME = "VelociraptorServer"  # the server certificate's name (constants.PinnedServerName)
API_KEYS = ("ca_certificate", "client_cert", "client_private_key", "api_connection_string")
# plugins and functions that read data already on the server, or are pure; everything else is refused
READS = {"clients", "client_info", "client_metadata", "flows", "get_flow", "flow_results", "flow_logs",
         "enumerate_flow", "uploads", "hunts", "hunt_info", "hunt_flows", "hunt_results", "source", "monitoring",
         "monitoring_logs", "artifact_definitions", "get_client_monitoring", "get_server_monitoring", "timeline",
         "timelines", "notebook_get", "orgs", "org", "whoami", "server_metadata", "inventory", "link_to", "gui_users"}
PURE = {"scope", "foreach", "chain", "if", "get", "dict", "to_dict", "items", "array", "enumerate", "count", "sum",
        "min", "max", "len", "format", "str", "int", "atoi", "now", "timestamp", "humanize", "upcase", "lowcase",
        "strip", "split", "join", "regex_replace", "parse_json", "parse_json_array", "serialize", "base64encode",
        "base64decode", "typeof", "filter", "flatten", "range", "set", "lazy_dict", "column_filter", "grok",
        "parse_string_with_regex", "url", "ip", "cidr_contains", "all", "any", "version",
        "unhex", "utf16", "utf16_encode", "sort", "uniq", "basename", "dirname", "path_join", "path_split"}
KEYWORDS = {"select", "from", "where", "and", "or", "not", "in", "as", "limit", "order", "group", "by", "let", "desc"}
_NOISE = re.compile(r"'''.*?'''|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|/\*.*?\*/|--[^\n]*|//[^\n]*", re.S)
_CLIENT, _FLOW, _HUNT = re.compile(r"C\.[0-9a-f]{1,40}|server"), re.compile(r"F\.[A-Za-z0-9]{1,40}"), \
    re.compile(r"H\.[A-Za-z0-9]{1,40}")
_ARTIFACT = re.compile(r"[A-Za-z0-9_.]{1,200}(/[A-Za-z0-9_ .-]{1,100})?")
GUI_ROUTES = {
    "SearchClients": {"query", "limit", "offset", "sort", "name_only", "filter"},
    "GetClientFlows": {"client_id", "start_row", "rows", "sort_column", "sort_direction", "filter_column", "filter_regex"},
    "GetFlowDetails": {"client_id", "flow_id", "offset", "count"},
    "GetHuntTable": {"start_row", "rows", "sort_column", "sort_direction", "filter_column", "filter_regex"},
    "GetTable": {"client_id", "flow_id", "artifact", "hunt_id", "type", "start_row", "rows", "sort_column",
                 "sort_direction", "filter_column", "filter_regex", "start_time", "end_time"},
}
_GUI_PATH = re.compile(r"(?:/[A-Za-z0-9_.-]+)*/api/v1/([A-Za-z]+)")


# ------------------------------------------------------------------ the api_client config file (no YAML dependency)
def parse_api_config(text: str) -> dict:
    """Read an api_client config: `key: value` lines and `key: |` PEM blocks, as `velociraptor config api_client`
    writes them. Only the keys Switchboard needs are kept."""
    out: dict[str, str] = {}
    key, block, indent = None, None, None

    def close():
        out[key] = "\n".join(block).strip("\n") + "\n"

    for line in (text or "").replace("\r\n", "\n").split("\n"):
        if block is not None:
            ind = len(line) - len(line.lstrip(" "))
            if not line.strip():
                block.append("")
                continue
            if indent is None:
                indent = ind
            if ind >= indent > 0:
                block.append(line[indent:])
                continue
            close()
            block = None
        m = re.match(r"^([A-Za-z_]+):\s*(.*?)\s*$", line)
        if not m:
            continue
        key, val = m.groups()
        if val in ("|", "|-", "|+"):
            block, indent = [], None
        elif val.startswith('"'):
            out[key] = json.loads(val)
        else:
            out[key] = val.strip("'")
    if block is not None:
        close()
    missing = [k for k in API_KEYS if not out.get(k)]
    if missing:
        raise SwitchboardError(f"The API client config is missing {', '.join(missing)}; paste the whole file from "
                               "velociraptor config api_client.")
    for k in API_KEYS[:3]:
        if "-----BEGIN" not in out[k]:
            raise SwitchboardError(f"{k} in the API client config is not a PEM block.")
    keep = (*API_KEYS, "name", "pinned_server_name")
    return {k: out[k] for k in keep if out.get(k)}


# ------------------------------------------------------------------ VQL guard
def _string_body(text: str) -> str:
    if text.startswith("'''"):
        return text[3:-3]
    return text[1:-1] if text[0] in "'\"" else ""  # comments have no body to check


def check_vql(vql: str, _depth: int = 0) -> None:
    if not (vql or "").strip():
        raise Refused("guard", "the VQL is empty")
    if len(vql) > 50_000:
        raise Refused("guard", "the VQL is longer than 50,000 characters")
    if _depth > 4:
        raise Refused("guard", "lambdas or queries nested in strings more than 4 deep")
    for s in _NOISE.finditer(vql):  # VQL evaluates lambda strings ("x=>...") and may parse query strings
        body = _string_body(s.group(0))
        if "=>" in body:
            check_vql(body.split("=>", 1)[1], _depth + 1)
        elif re.match(r"(?is)\s*(select|let)\b", body):
            check_vql(body, _depth + 1)
    bare = _NOISE.sub(" ", vql)
    if "`" in bare:
        raise Refused("guard", "backtick-quoted names are not allowed in VQL sent through Switchboard")
    lets = [(m.start(1), m.group(1).lower())
            for m in re.finditer(r"\bLET\s+([A-Za-z_][A-Za-z0-9_]*)", bare, re.IGNORECASE)]
    for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_.]*)\s*\(", bare):
        name = m.group(1)
        low = name.lower()
        defined = {n for pos, n in lets if pos <= m.start(1)}  # VQL runs statements in order
        if low.startswith("artifact."):
            raise Refused("guard", f"{name}(): Artifact calls run artifacts on the server; read collected results "
                                   "with source() or hunt_results() instead")
        if "." in name:
            raise Refused("guard", f"{name}(): dotted calls are not on Switchboard's read-only VQL list")
        if low in KEYWORDS or low in defined or low in READS or low in PURE:
            continue
        raise Refused("guard", f"VQL {name}() is not on Switchboard's read-only list (reads of collected data and "
                               "pure functions only; collections, hunts, writes and network calls are refused)")


# ------------------------------------------------------------------ protobuf, by hand
def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _read_varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        if i >= len(buf):
            raise SwitchboardError("Velociraptor sent a truncated message")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7


def message(items: list[tuple[int, Any]]) -> bytes:
    """Encode (field number, value) pairs: ints as varints, str/bytes as length-delimited."""
    out = bytearray()
    for num, v in items:
        if isinstance(v, int):
            out += _varint(num << 3) + _varint(v)
        else:
            b = v.encode() if isinstance(v, str) else v
            out += _varint(num << 3 | 2) + _varint(len(b)) + b
    return bytes(out)


def fields(buf: bytes) -> Iterator[tuple[int, int, Any]]:
    """Decode a message into (field number, wire type, value); unknown fields are simply yielded."""
    i = 0
    while i < len(buf):
        key, i = _read_varint(buf, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _read_varint(buf, i)
        elif wt == 2:
            n, i = _read_varint(buf, i)
            v, i = bytes(buf[i:i + n]), i + n
        elif wt == 1:
            v, i = bytes(buf[i:i + 8]), i + 8
        elif wt == 5:
            v, i = bytes(buf[i:i + 4]), i + 4
        else:
            raise SwitchboardError(f"Velociraptor sent an unknown protobuf wire type {wt}")
        yield num, wt, v


def encode_args(vql: str, env: dict, timeout: int, org_id: str | None = None, max_row: int = 1000,
                max_wait: int = 1) -> bytes:
    """VQLCollectorArgs: Query=2 {VQL=1, Name=2}, env=3 {key=1, value=2}, max_row=4, max_wait=6, timeout=25, org_id=35."""
    return message([(2, message([(1, vql), (2, "switchboard")])),
                    *[(3, message([(1, str(k)), (2, str(v))])) for k, v in env.items()],
                    (4, max_row), (6, max_wait), (25, int(timeout)), *([(35, org_id)] if org_id else [])])


def decode_response(buf: bytes) -> dict:
    """VQLResponse: Response=1 (JSON array), JSONLResponse=10, Columns=2, total_rows=7, log=9."""
    rows: list = []
    cols: list[str] = []
    log, total = "", 0
    for num, _, v in fields(buf):
        if num == 1 and v:
            rows += json.loads(v)
        elif num == 10 and v:
            rows += [json.loads(line) for line in v.decode().splitlines() if line.strip()]
        elif num == 2:
            cols.append(v.decode())
        elif num == 9:
            log = v.decode()
        elif num == 7:
            total = v
        elif num == 15 and v:
            raise SwitchboardError("Velociraptor sent compressed results, which Switchboard does not read yet")
    return {"rows": rows, "columns": cols, "log": log, "total_rows": total}


def _secure_channel(address: str, secret: dict):
    import grpc
    creds = grpc.ssl_channel_credentials(root_certificates=secret["ca_certificate"].encode(),
                                         private_key=secret["client_private_key"].encode(),
                                         certificate_chain=secret["client_cert"].encode())
    return grpc.secure_channel(address, creds, options=[
        ("grpc.ssl_target_name_override", secret.get("pinned_server_name") or PINNED_NAME),
        ("grpc.max_receive_message_length", 256 * 1024 * 1024)])


def _table(data: dict) -> tuple[list[str], list[dict]]:
    """GetTable-style answer: columns plus rows[].json, each a JSON array in column order."""
    cols = [str(c) for c in data.get("columns") or []]
    rows = []
    for r in data.get("rows") or []:
        vals = json.loads(r.get("json") or "[]") if isinstance(r, dict) else []
        rows.append(dict(zip(cols, vals)))
    return cols, rows


class VelociraptorConnector(Connector):
    platform = "velociraptor"
    auth_methods = ("mtls_cert", "basic", "session_cookie")
    tools = {
        "clients": "Clients (endpoints): args {search? (e.g. host:dc01, label:finance), limit? default 1000}",
        "flows": "Collections on a client: args {client_id (C.xxxx), limit?}",
        "flow": "One collection's details: args {client_id, flow_id (F.xxxx)}",
        "hunts": "Hunts: args {limit?}",
        "results": "Collected rows: args {artifact (Name or Name/Source), and client_id + flow_id, or hunt_id; limit?}",
    }
    languages = ("VQL run on the Velociraptor server over data already collected (API connections only), e.g. "
                 "SELECT * FROM source(client_id='C.1', flow_id='F.2', artifact='Windows.System.Pslist') "
                 "WHERE Name =~ 'powershell'. Read plugins and pure functions only: collect_client, hunt, execve, "
                 "Artifact.* calls, writes and network calls are refused. The time range is passed as StartTime and "
                 "EndTime variables; filter with them yourself (results are not filtered automatically).")
    examples = (
        {"purpose": "Clients seen in the last day", "query": "SELECT client_id, os_info.hostname AS host, last_seen_at "
                                                             "FROM clients() WHERE last_seen_at > now() - 86400"},
        {"purpose": "Collections on a client", "query": "SELECT session_id, request.artifacts AS artifacts, state, "
                                                        "create_time FROM flows(client_id='C.1234abcd')"},
        {"purpose": "Process list results from a hunt", "query": "SELECT * FROM hunt_results(hunt_id='H.1234', "
                                                                 "artifact='Windows.System.Pslist') "
                                                                 "WHERE Name =~ '(?i)powershell'"},
    )
    config_fields = (
        {"name": "mode", "label": "Connect through", "type": "select", "default": "api",
         "options": [("api", "API (gRPC, client certificate; VQL)"), ("gui", "GUI web API (basic or SSO cookie; lookups)")]},
        {"name": "api_address", "label": "API address override (optional)", "placeholder": "velo.example.com:8001",
         "help": "API mode: defaults to api_connection_string from the pasted API client config."},
        {"name": "url", "label": "GUI URL (GUI mode)", "placeholder": "https://velo.example.com:8889"},
        {"name": "org_id", "label": "Org id (optional)", "placeholder": "root"},
        {"name": "verify_tls", "label": "Verify TLS certificate (GUI mode)", "type": "bool", "default": True},
        {"name": "ca_cert", "label": "CA bundle path (GUI mode, optional)", "placeholder": "/certs/velo-ca.pem"},
        {"name": "timeout_seconds", "label": "Query timeout (seconds)", "type": "number", "default": 600},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        mode = config.get("mode") or "api"
        if mode not in ("api", "gui"):
            raise SwitchboardError("mode must be 'api' or 'gui'")
        addr = (config.get("api_address") or "").strip() or None
        if addr and not re.fullmatch(r"[A-Za-z0-9.-]+:\d{1,5}", addr):
            raise SwitchboardError("api_address must look like host:port")
        url = (config.get("url") or "").strip().rstrip("/") or None
        if mode == "gui" and not (url and re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9_./-]*)?", url)):
            raise SwitchboardError("GUI mode needs the GUI url, like https://velo.example.com:8889")
        org = (config.get("org_id") or "").strip() or None
        if org and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", org):
            raise SwitchboardError("org_id must be an org id such as root or O123")
        return {"mode": mode, "api_address": addr, "url": url, "org_id": org,
                "verify_tls": bool(config.get("verify_tls", True)), "ca_cert": config.get("ca_cert") or None,
                "timeout_seconds": float(config.get("timeout_seconds") or 600)}

    def base_hosts(self, config: dict) -> set[str]:
        if config.get("mode") == "gui" and config.get("url"):
            return {urlsplit(config["url"]).hostname.lower()}
        return {config["api_address"].rsplit(":", 1)[0].lower()} if config.get("api_address") else set()

    # ------------------------------------------------------------------ GUI allow-list (GET reads only)
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        if parts.query:
            raise Refused("allowlist", "query strings must be passed as checked parameters, not in the URL")
        m = _GUI_PATH.fullmatch(parts.path)
        if method.upper() != "GET" or body is not None or not m or m.group(1) not in GUI_ROUTES:
            raise Refused("allowlist", f"{method.upper()} {parts.path} is not an allowed read-only operation")
        extra = set(params or {}) - GUI_ROUTES[m.group(1)]
        if extra:
            raise Refused("allowlist", f"parameter(s) {sorted(extra)} are not allowed on {m.group(1)}")
        return f"gui.{m.group(1)}"

    def check_query(self, query: str, options: dict) -> None:
        if options:
            raise Refused("guard", f"option(s) {sorted(options)} are not supported for Velociraptor")
        check_vql(query)

    # ------------------------------------------------------------------ API mode: VQL over gRPC
    def _vql(self, ctx, vql: str, env: dict, route: str) -> Result:
        check_vql(vql)  # also for the fixed lookup queries: nothing reaches the server unchecked
        cfg, conn = ctx.connection["config"], ctx.connection
        cred = ctx.repo.get_credential(conn["id"])
        secret = (cred or {}).get("secret") or {}
        if secret.get("type") != "mtls_cert":
            ctx.repo.set_connection_status(conn["id"], "needs_reauth", "no API client config")
            raise AuthRequired(f"{conn['name']}: paste the Velociraptor API client config in the Switchboard UI.")
        address = cfg.get("api_address") or secret["api_connection_string"]
        left = (ctx.deadline - time.monotonic()) if ctx.deadline else cfg["timeout_seconds"]
        timeout = max(5, int(min(left, cfg["timeout_seconds"])))
        import grpc
        channel = (CHANNEL_FACTORY or _secure_channel)(address, secret)
        rows: list = []
        cols: list[str] = []
        logs: list[str] = []
        t0, status = time.monotonic(), "ok"
        try:
            call = channel.unary_stream("/proto.API/Query", request_serializer=None, response_deserializer=None)
            for part in call(encode_args(vql, env, timeout, cfg.get("org_id")), timeout=timeout + 10):
                d = decode_response(part)
                rows += d["rows"]
                cols = cols or d["columns"]
                if d["log"]:
                    logs.append(d["log"][:500])
        except grpc.RpcError as e:
            status = e.code().name if hasattr(e, "code") else "error"
            if status in ("UNAUTHENTICATED", "PERMISSION_DENIED"):
                ctx.repo.set_connection_status(conn["id"], "needs_reauth", f"API refused ({status})")
                raise AuthRequired(f"{conn['name']}: Velociraptor refused the API client ({status}); it needs the "
                                   "api role (ANY_QUERY).") from None
            raise SwitchboardError(f"Velociraptor API error {status}: {(e.details() or '')[:500]}") from None
        finally:
            channel.close()
            ctx.http_calls += 1
            ctx._audit("grpc.request", {"route": route, "address": address, "status": status, "rows": len(rows),
                                        "ms": int((time.monotonic() - t0) * 1000)})
        flat = [flatten(r) if isinstance(r, dict) else {"value": r} for r in rows]
        errors = [x for x in logs if re.search(r"(?i)\berror\b|not found|symbol", x)]
        return Result(cols or columns_of(flat), flat, {"rows": len(flat)},
                      {"rows": len(flat), **({"vql_log": logs[-20:]} if logs else {}),
                       **({"note": "the server logged errors; check vql_log"} if errors else {})})

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        if ctx.connection["config"]["mode"] != "api":
            raise SwitchboardError("Free VQL needs an API (client certificate) connection; on a GUI connection use "
                                   "the clients, flows, flow, hunts and results lookups.")
        start, end = tr.iso()
        return self._vql(ctx, query, {"StartTime": start, "EndTime": end}, "vql.query")

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        if tool not in self.tools:
            raise SwitchboardError(f"Velociraptor has no lookup {tool!r}; available: {sorted(self.tools)}")
        a = dict(args or {})
        allowed = {"clients": {"search"}, "flows": {"client_id"}, "flow": {"client_id", "flow_id"}, "hunts": set(),
                   "results": {"artifact", "client_id", "flow_id", "hunt_id"}}[tool] | {"limit"}
        extra = set(a) - allowed
        if extra:
            raise SwitchboardError(f"{tool} accepts {sorted(allowed)}; not {sorted(extra)}")
        limit = a.pop("limit", 1000)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1_000_000:
            raise SwitchboardError("limit must be a whole number from 1 to 1,000,000")
        for k, rx in (("client_id", _CLIENT), ("flow_id", _FLOW), ("hunt_id", _HUNT), ("artifact", _ARTIFACT)):
            if k in a and not (isinstance(a[k], str) and rx.fullmatch(a[k])):
                raise SwitchboardError(f"{k} {a.get(k)!r} is not a valid Velociraptor {k.replace('_', ' ')}")
        if "search" in a and (not isinstance(a["search"], str) or len(a["search"]) > 200):
            raise SwitchboardError("search must be text under 200 characters")
        need = {"flows": ["client_id"], "flow": ["client_id", "flow_id"], "results": ["artifact"]}.get(tool, [])
        if tool == "results" and not ({"client_id", "flow_id"} <= set(a) or "hunt_id" in a):
            need = need + ["client_id and flow_id, or hunt_id"]
        missing = [k for k in need if k not in a]
        if missing:
            raise SwitchboardError(f"{tool} needs {', '.join(missing)}")
        if ctx.connection["config"]["mode"] == "gui":
            return self._gui_lookup(ctx, tool, a, limit)
        env = {{"search": "Search", "client_id": "ClientId", "flow_id": "FlowId", "hunt_id": "HuntId",
                "artifact": "Artifact"}[k]: v for k, v in a.items()}
        vql = {
            "clients": ("SELECT client_id, os_info.hostname AS hostname, os_info.system AS os, os_info.release AS "
                        "release, last_seen_at, last_ip, labels FROM clients("
                        + ("search=Search" if "search" in a else "") + f") LIMIT {limit}"),
            "flows": f"SELECT * FROM flows(client_id=ClientId) LIMIT {limit}",
            "flow": "SELECT * FROM flows(client_id=ClientId, flow_id=FlowId)",
            "hunts": f"SELECT * FROM hunts() LIMIT {limit}",
            "results": (f"SELECT * FROM hunt_results(hunt_id=HuntId, artifact=Artifact) LIMIT {limit}" if "hunt_id" in a
                        else f"SELECT * FROM source(client_id=ClientId, flow_id=FlowId, artifact=Artifact) LIMIT {limit}"),
        }[tool]
        return self._vql(ctx, vql, env, f"vql.{tool}")

    # ------------------------------------------------------------------ GUI mode
    def _gui(self, ctx, name: str, params: dict) -> dict:
        cfg = ctx.connection["config"]
        h = {"Grpc-Metadata-OrgId": cfg["org_id"]} if cfg.get("org_id") else None
        r = ctx.http("GET", f"{cfg['url']}/api/v1/{name}", params=params, headers=h)
        try:
            data = r.json() if r.content else {}
        except ValueError:
            data = {"message": r.text[:500]}
        if r.status_code >= 400:
            raise SwitchboardError(f"Velociraptor returned HTTP {r.status_code}: {str(data.get('message', data))[:1000]}")
        return data

    def _gui_lookup(self, ctx, tool: str, a: dict, limit: int) -> Result:
        if tool == "clients":
            data = self._gui(ctx, "SearchClients", {"query": a.get("search") or "all", "limit": limit})
            rows = [flatten(x) for x in data.get("items") or []]
            return Result(columns_of(rows), rows, {"total": data.get("total")})
        if tool == "flow":
            data = self._gui(ctx, "GetFlowDetails", {"client_id": a["client_id"], "flow_id": a["flow_id"]})
            rows = [flatten(data.get("context") or {})]
            return Result(columns_of(rows), rows, {})
        name, params = {"flows": ("GetClientFlows", {"client_id": a.get("client_id")}),
                        "hunts": ("GetHuntTable", {}),
                        "results": ("GetTable", {k: a[k] for k in ("client_id", "flow_id", "hunt_id", "artifact")
                                                 if k in a})}[tool]
        data = self._gui(ctx, name, {**params, "start_row": 0, "rows": limit})
        cols, rows = _table(data)
        return Result(cols, rows, {"total_rows": data.get("total_rows")})

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        return {
            "mtls_cert": [{"name": "api_config", "multiline": True, "secret": True,
                           "label": "API client config (contents of the file from velociraptor --config "
                                    "server.config.yaml config api_client --name switchboard --role api out.yaml)"}],
            "basic": [{"name": "username", "label": "GUI user", "secret": False},
                      {"name": "password", "label": "Password", "secret": True}],
            "session_cookie": [{"name": "value", "label": "VelociraptorAuth cookie value (DevTools → Application → "
                                                         "Cookies), for SSO logins", "secret": True}],
        }.get(method, [])

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        t = cred.get("type")
        if t == "basic":
            import base64
            tok = base64.b64encode(f"{cred['username']}:{cred['password']}".encode()).decode()
            return AuthMaterial({"Authorization": f"Basic {tok}"})
        if t == "cookie":
            return AuthMaterial({"Cookie": f"VelociraptorAuth={cred['value']}"})
        raise AuthRequired("This Velociraptor connection signs in with an API client config, which is not used for "
                           "web requests; switch the connection to GUI mode or use VQL.")

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        mode = connection["config"]["mode"]
        if method == "mtls_cert":
            if mode != "api":
                raise SwitchboardError("An API client config needs an API-mode connection.")
            return {"type": "mtls_cert", **parse_api_config(inputs.get("api_config") or "")}
        if mode != "gui":
            raise SwitchboardError("Basic and cookie sign-in need a GUI-mode connection.")
        if method == "basic":
            user, pw = (inputs.get("username") or "").strip(), inputs.get("password") or ""
            if not user or not pw:
                raise SwitchboardError("Username and password are required.")
            return {"type": "basic", "username": user, "password": pw}
        if method == "session_cookie":
            v = (inputs.get("value") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,8192}", v):
                raise SwitchboardError("Paste the VelociraptorAuth cookie value.")
            return {"type": "cookie", "value": v}
        raise SwitchboardError(f"Unknown sign-in method {method!r}")

    def probe(self, ctx) -> dict:
        if ctx.connection["config"]["mode"] != "api":
            return {"write_capable": None, "identity": None,
                    "detail": "GUI mode sends GET lookups only. Give the user the reader role where you can."}
        r = self._vql(ctx, "SELECT * FROM whoami()", {}, "vql.probe")
        who = (r.rows[0].get("Name") or r.rows[0].get("name") or r.rows[0].get("_value")) if r.rows else None
        return {"write_capable": None, "identity": who,
                "detail": "Switchboard sends read-only VQL only. Give the API user just the api role: it cannot "
                          "collect, hunt, run programs or write files."}


REGISTRY["velociraptor"] = VelociraptorConnector()
