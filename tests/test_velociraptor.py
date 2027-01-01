import json
from concurrent import futures

import grpc
import httpx
import pytest

from fakes import platform_fields

from switchboard.connectors import velociraptor as vr
from switchboard.connectors.velociraptor import VelociraptorConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.util import Refused, SwitchboardError

PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake\nline2\n-----END CERTIFICATE-----"
API_YAML = f"""ca_certificate: |
  {PEM.replace(chr(10), chr(10) + '  ')}
client_cert: |
  {PEM.replace(chr(10), chr(10) + '  ')}
client_private_key: |
  -----BEGIN RSA PRIVATE KEY-----
  MIIEkey
  -----END RSA PRIVATE KEY-----
api_connection_string: 10.0.0.5:8001
name: switchboard
"""
GUI = "https://vr.acme.test:8889"


# ------------------------------------------------------------------ config file, guard, wire format
def test_api_config_is_read_without_yaml():
    cfg = vr.parse_api_config(API_YAML)
    assert cfg["ca_certificate"] == PEM + "\n" and cfg["api_connection_string"] == "10.0.0.5:8001"
    assert cfg["client_private_key"].startswith("-----BEGIN RSA PRIVATE KEY-----\nMIIEkey")
    with pytest.raises(SwitchboardError):
        vr.parse_api_config("name: x\n")


@pytest.mark.parametrize("vql", [
    "SELECT client_id, os_info.hostname FROM clients() WHERE last_seen_at > now() - 86400",
    "SELECT * FROM source(client_id='C.1', flow_id='F.2', artifact='Windows.System.Pslist') LIMIT 100",
    "LET hosts = SELECT client_id FROM clients(search='host:dc') "
    "SELECT * FROM foreach(row=hosts, query={SELECT * FROM flows(client_id=client_id)})",
    "LET f(x) = upcase(string=x) SELECT f(x='a') AS y FROM scope()",
    "SELECT * FROM hunt_results(hunt_id='H.1', artifact='Generic.Client.Info') -- collect_client() in a comment",
    "SELECT format(format='execve(%v)', args='x') FROM scope()",  # a name inside a string is not a call
    "SELECT filter(list=[1, 2], condition=\"x=>x > 1\") FROM scope()",  # a lambda using only allowed names
])
def test_vql_reads_allowed(vql):
    vr.check_vql(vql)


@pytest.mark.parametrize("vql,word", [
    ("SELECT collect_client(client_id='C.1', artifacts='Windows.KapeFiles.Targets') FROM scope()", "collect_client"),
    ("SELECT * FROM execve(argv=['whoami'])", "execve"),
    ("SELECT * FROM Artifact.Windows.System.Pslist()", "Artifact"),
    ("SELECT * FROM query(query={SELECT * FROM clients()}, org_id='O.2')", "query"),
    ("SELECT * FROM secrets()", "secrets"),
    ("SELECT hunt(artifacts='X') FROM scope()", "hunt"),
    ("SELECT label(client_id='C.1', labels='x', op='set') FROM scope()", "label"),
    ("SELECT * FROM http_client(url='https://x')", "http_client"),
    ("SELECT * FROM clients() /* ok */ ; SELECT rm(filename='/x') FROM scope()", "rm"),
    ("SELECT * FROM mystery_plugin()", "mystery_plugin"),
    # lambdas are strings that VQL evaluates
    ("SELECT filter(list=[1], condition=\"x=>collect_client(client_id='C.1', artifacts='G')\") FROM scope()",
     "collect_client"),
    ("SELECT * FROM foreach(row=[1], query=\"SELECT * FROM execve(argv=['id'])\")", "execve"),
    # a LET only shadows names used after it
    ("SELECT * FROM collect_client(client_id='C.1', artifacts='X')\nLET collect_client = 1", "collect_client"),
    ("SELECT * FROM `execve`(argv=['id'])", "backtick"),
    ("SELECT * FROM parse_records_with_regex(file='/etc/shadow', regex='(?P<x>.+)')", "parse_records_with_regex"),
])
def test_vql_writes_and_unknowns_refused(vql, word):
    with pytest.raises(Refused, match=word):
        vr.check_vql(vql)


def test_wire_format_round_trip():
    msg = vr.encode_args("SELECT * FROM clients()", {"Search": "dc01"}, timeout=30, org_id="O.1")
    f = list(vr.fields(msg))
    query = dict((n, v) for n, _, v in vr.fields(next(v for n, _, v in f if n == 2)))
    assert query[1] == b"SELECT * FROM clients()"
    env = dict((n, v) for n, _, v in vr.fields(next(v for n, _, v in f if n == 3)))
    assert env == {1: b"Search", 2: b"dc01"}
    assert (25, 0, 30) in f and (35, 2, b"O.1") in f
    resp = vr.message([(1, json.dumps([{"a": 1}, {"a": 2}])), (2, "a"), (7, 2), (99, "ignored")])
    assert vr.decode_response(resp) == {"rows": [{"a": 1}, {"a": 2}], "columns": ["a"], "log": "", "total_rows": 2}


# ------------------------------------------------------------------ API mode, against a real in-process gRPC server
class FakeVelociraptor:
    def __init__(self):
        self.seen = []

    def query(self, request: bytes, context):
        f = list(vr.fields(request))
        q = dict((n, v) for n, _, v in vr.fields(next(v for n, _, v in f if n == 2)))
        env = {}
        for n, _, v in f:
            if n == 3:
                d = dict((k, x) for k, _, x in vr.fields(v))
                env[d[1].decode()] = d[2].decode()
        self.seen.append((q[1].decode(), env))
        yield vr.message([(9, "Starting query")])
        yield vr.message([(1, json.dumps([{"client_id": "C.1", "hostname": "dc01"}])), (2, "client_id"), (2, "hostname")])


@pytest.fixture
def server(monkeypatch):
    fake = FakeVelociraptor()
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    handler = grpc.method_handlers_generic_handler("proto.API", {
        "Query": grpc.unary_stream_rpc_method_handler(fake.query, request_deserializer=None, response_serializer=None)})
    srv.add_generic_rpc_handlers((handler,))
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    monkeypatch.setattr(vr, "CHANNEL_FACTORY", lambda address, secret: grpc.insecure_channel(f"127.0.0.1:{port}"))
    yield fake
    srv.stop(0)


def make(parts, transport=None, mode="api"):
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    if mode == "api":
        c = repo.create_connection("CASE1", "vr", "velociraptor", {"mode": "api"}, "mtls_cert", "admin")
        repo.put_credential(c["id"], "mtls_cert", {"type": "mtls_cert", **vr.parse_api_config(API_YAML)}, "admin")
    else:
        c = repo.create_connection("CASE1", "vr", "velociraptor", {"mode": "gui", "url": GUI}, "basic", "admin")
        repo.put_credential(c["id"], "basic", {"type": "basic", "username": "reader", "password": "pw"}, "admin")
    eng = Engine(repo, Gateway(repo, transport or httpx.MockTransport(lambda r: httpx.Response(404))), parts.evidence,
                 wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent


def test_vql_query_runs_server_side_and_is_audited(parts, server):
    eng, agent = make(parts)
    out = eng.submit(agent, "vr", "SELECT client_id, os_info.hostname AS hostname FROM clients()", "which clients",
                     "2026-12-31T00:00:00Z", "2026-12-31T06:00:00Z")
    assert out["status"] == "succeeded", out
    assert platform_fields(out["rows"]) == [{"client_id": "C.1", "hostname": "dc01"}]
    vql, env = server.seen[0]
    assert env == {"StartTime": "2026-12-31T00:00:00Z", "EndTime": "2026-12-31T06:00:00Z"}
    recs = [r for r in parts.auditor.for_case("CASE1").read_all() if r["action"] == "grpc.request"]
    assert recs and recs[-1]["details"]["route"] == "vql.query" and recs[-1]["details"]["address"] == "10.0.0.5:8001"


def test_refused_vql_never_reaches_the_server(parts, server):
    eng, agent = make(parts)
    out = eng.submit(agent, "vr", "SELECT collect_client(client_id='C.1', artifacts='X') FROM scope()", "collect", "-1h")
    assert out["status"] == "refused" and server.seen == []


def test_lookups_pass_values_as_variables_not_text(parts, server):
    eng, agent = make(parts)
    out = eng.submit(agent, "vr", "clients", "find dc01", tool="lookup", options={"search": "host:dc01' OR 1"})
    assert out["status"] == "succeeded", out
    vql, env = server.seen[-1]
    assert "host:dc01" not in vql and env["Search"] == "host:dc01' OR 1"
    out = eng.submit(agent, "vr", "results", "pslist", tool="lookup",
                     options={"client_id": "C.1", "flow_id": "F.2", "artifact": "Windows.System.Pslist"})
    assert out["status"] == "succeeded" and server.seen[-1][1]["FlowId"] == "F.2"
    out = eng.submit(agent, "vr", "results", "bad id", tool="lookup", options={"client_id": "C.1;x", "flow_id": "F.2"})
    assert out["status"] in ("failed", "refused")


def test_sign_in_needs_a_complete_api_config():
    c = VelociraptorConnector()
    conn = {"config": c.validate_config({"mode": "api"}), "caller": None}
    cred = c.sign_in(conn, "mtls_cert", {"api_config": API_YAML}, None)
    assert cred["type"] == "mtls_cert" and cred["api_connection_string"] == "10.0.0.5:8001"
    with pytest.raises(SwitchboardError):
        c.sign_in(conn, "mtls_cert", {"api_config": "api_connection_string: x:1\n"}, None)


# ------------------------------------------------------------------ GUI mode (browser sign-in), read-only GETs
def gui_handler(request: httpx.Request) -> httpx.Response:
    assert request.method == "GET"
    if request.headers.get("authorization") != "Basic cmVhZGVyOnB3":
        return httpx.Response(401)
    p, q = request.url.path, dict(request.url.params)
    if p == "/api/v1/SearchClients":
        return httpx.Response(200, json={"items": [{"client_id": "C.1", "os_info": {"hostname": "dc01"},
                                                    "last_seen_at": "1767261600000000"}], "total": "1"})
    if p == "/api/v1/GetTable" and q.get("flow_id") == "F.2":
        return httpx.Response(200, json={"columns": ["Pid", "Name"], "rows": [{"json": '[4, "System"]'},
                                                                             {"json": '[812, "lsass.exe"]'}],
                                         "total_rows": "2"})
    return httpx.Response(404, json={"message": "not found"})


def test_gui_allow_list():
    c = VelociraptorConnector()
    assert c.check_http("GET", f"{GUI}/api/v1/GetTable", {"client_id": "C.1", "flow_id": "F.2", "rows": 10}, None) == \
        "gui.GetTable"
    for method, url, params in [("POST", f"{GUI}/api/v1/CollectArtifact", None),
                                ("POST", f"{GUI}/api/v1/NewNotebook", None),
                                ("GET", f"{GUI}/api/v1/GetTable", {"download_format": "csv"}),
                                ("GET", f"{GUI}/api/v1/CreateDownload", None),
                                ("GET", f"{GUI}/api/v1/VFSGetBuffer", None)]:
        with pytest.raises(Refused):
            c.check_http(method, url, params, None)


def test_gui_lookups_and_no_free_vql(parts):
    eng, agent = make(parts, httpx.MockTransport(gui_handler), mode="gui")
    out = eng.submit(agent, "vr", "clients", "find dc01", tool="lookup", options={"search": "dc01"})
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["os_info.hostname"] == "dc01"
    out = eng.submit(agent, "vr", "results", "pslist", tool="lookup", options={"client_id": "C.1", "flow_id": "F.2",
                                                                              "artifact": "Windows.System.Pslist"})
    assert out["rows"] == [{"Pid": 4, "Name": "System"}, {"Pid": 812, "Name": "lsass.exe"}]
    out = eng.submit(agent, "vr", "SELECT * FROM clients()", "free vql", "-1h")
    assert out["status"] == "failed" and "API" in out["error"]
