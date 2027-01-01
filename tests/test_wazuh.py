import base64
import json
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from switchboard.connectors import wazuh
from switchboard.connectors.wazuh import WazuhConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.util import Refused, SwitchboardError

ALERT = {"timestamp": "2026-12-30T10:00:00.000+0000", "rule": {"id": "60106", "level": 5,
         "description": "Windows logon success", "mitre": {"id": ["T1078"]}}, "agent": {"id": "001", "name": "dc01"}}


class FakeWazuh:
    """Indexer on wz.test:9200, dashboard on wzd.test, server API on wz.test:55000."""

    def __init__(self, roles=("readall",)):
        self.requests = []
        self.ppl_body = None
        self.mints = 0
        self.roles = list(roles)
        self.valid_tokens = set()

    def indexer(self, method, path, body):
        p = urlparse(path).path
        if p == "/_plugins/_security/authinfo":
            return 200, {"user_name": "hunter", "roles": self.roles, "backend_roles": []}
        if p.endswith("/_search"):
            self.search_body = body
            return 200, {"took": 1, "hits": {"total": {"value": 1}, "hits": [
                {"_index": "wazuh-alerts-4.x-2026.12.30", "_id": "a1", "_source": ALERT}]}}
        if p == "/_plugins/_ppl":
            self.ppl_body = body
            return 200, {"schema": [{"name": "rule.id", "type": "string"}, {"name": "count()", "type": "integer"}],
                         "datarows": [["60106", 12], ["5715", 3]], "total": 2, "size": 2}
        return 404, {"error": f"no route {method} {p}"}

    def api(self, request):
        path = request.url.path
        if path == "/security/user/authenticate" and request.method == "POST":
            if request.headers.get("authorization") != "Basic " + base64.b64encode(b"wazuh-ro:pw").decode():
                return httpx.Response(401, json={"title": "Unauthorized"})
            self.mints += 1
            tok = f"JWT{self.mints}"
            self.valid_tokens.add(tok)
            return httpx.Response(200, json={"data": {"token": tok}, "error": 0})
        if request.headers.get("authorization", "")[7:] not in self.valid_tokens:
            return httpx.Response(401, json={"title": "Unauthorized", "detail": "Invalid token"})
        if path == "/agents":
            return httpx.Response(200, json={"data": {"affected_items": [{"id": "001", "name": "dc01", "status": "active"}],
                                                      "total_affected_items": 1}, "error": 0})
        if path == "/syscollector/001/processes":
            return httpx.Response(200, json={"data": {"affected_items": [{"name": "powershell.exe", "pid": "4242",
                                                                          "cmd": "powershell -enc AAA"}]}, "error": 0})
        if path == "/security/users/me/policies":
            return httpx.Response(200, json={"data": {"agent:read": {"agent:id:*": "allow"}, "rbac_mode": "white"},
                                             "error": 0})
        return httpx.Response(404, json={"title": "Not Found", "detail": path})

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.port == 55000:
            return self.api(request)
        body = json.loads(request.content) if request.content else None
        if request.url.path == "/auth/login":
            if request.headers.get("osd-xsrf") != "true":
                return httpx.Response(400, json={"message": "Request must contain the osd-xsrf header."})
            return httpx.Response(200, json={"username": body["username"]},
                                  headers={"set-cookie": "security_authentication=Fe26.wz; Path=/; HttpOnly"})
        if request.url.path == "/api/console/proxy":
            q = parse_qs(urlparse(str(request.url)).query)
            status, data = self.indexer(q["method"][0], q["path"][0], body)
        else:
            status, data = self.indexer(request.method, request.url.raw_path.decode(), body)
        return httpx.Response(status, json=data)


@pytest.fixture
def fake(monkeypatch):
    f = FakeWazuh()
    monkeypatch.setattr(wazuh, "TOKEN_TRANSPORT", httpx.MockTransport(f.handler))
    return f


def make(parts, fake, mode="indexer", secret=None):
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    url = "https://wz.test:9200" if mode == "indexer" else "https://wzd.test"
    conn = repo.create_connection("CASE1", "wz", "wazuh", {"url": url, "mode": mode, "api_url": "https://wz.test:55000"},
                                  "basic", "admin")
    repo.put_credential(conn["id"], "basic", secret or {"type": "basic", "username": "hunter", "password": "pw1",
                                                        "api_username": "wazuh-ro", "api_password": "pw"}, "admin")
    eng = Engine(repo, Gateway(repo, httpx.MockTransport(fake.handler)), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent, repo.get_connection("CASE1", "wz")


# ------------------------------------------------------------------ config and guard
def test_config_defaults_and_api_url_checked():
    c = WazuhConnector()
    cfg = c.validate_config({"url": "https://wz.test:9200"})
    assert cfg["time_field"] == "timestamp" and cfg["mode"] == "indexer" and cfg["api_url"] is None
    assert c.base_hosts(c.validate_config({"url": "https://a.test:9200", "api_url": "https://b.test:55000"})) == {"a.test", "b.test"}
    with pytest.raises(SwitchboardError):
        c.validate_config({"url": "https://wz.test", "api_url": "ftp://x"})


@pytest.mark.parametrize("method,path", [
    ("GET", "/agents"), ("GET", "/agents/summary/status"), ("GET", "/syscollector/001/processes"),
    ("GET", "/sca/001"), ("GET", "/sca/001/checks/cis_win11"), ("GET", "/syscheck/001"), ("GET", "/rules"),
    ("GET", "/mitre/techniques"), ("GET", "/security/users/me/policies"), ("GET", "/"),
])
def test_server_api_reads_allowed(method, path):
    c = WazuhConnector()
    cfg = c.validate_config({"url": "https://wz.test:9200", "api_url": "https://wz.test:55000"})
    assert c.check_http(method, f"https://wz.test:55000{path}", {"limit": 10}, None) == "wazuh.api"


@pytest.mark.parametrize("method,path", [
    ("PUT", "/active-response"), ("DELETE", "/agents"), ("PUT", "/agents/001/restart"), ("POST", "/events"),
    ("GET", "/agents/001/key"), ("GET", "/manager/version/check"), ("GET", "/security/user/authenticate"),
    ("PUT", "/syscheck"), ("GET", "/syscollector/001/../../agents/001/key"),
])
def test_server_api_writes_refused(method, path):
    with pytest.raises(Refused):
        WazuhConnector().check_http(method, f"https://wz.test:55000{path}", None, None)


def test_server_api_unknown_param_refused():
    with pytest.raises(Refused):
        WazuhConnector().check_http("GET", "https://wz.test:55000/agents", {"wait_for_complete": "true"}, None)


@pytest.mark.parametrize("query,options", [
    ("source=wazuh-alerts-* | stats count() by rule.id", {"language": "ppl"}),
    ("search source=wazuh-archives-* | where agent.name = 'dc01' | head 50", {"language": "ppl"}),
    ('{"query": {"term": {"rule.id": "60106"}}}', {}),
])
def test_queries_allowed(query, options):
    WazuhConnector().check_query(query, options)


@pytest.mark.parametrize("query,options", [
    ("source=.opendistro_security | head 1", {"language": "ppl"}),
    ("source=wazuh-alerts-* | kmeans centroids=3", {"language": "ppl"}),
    ("source=wazuh-alerts-* | join left=a right=b on a.x = b.x [ source=other ]", {"language": "ppl"}),
    ("stats count() by rule.id", {"language": "ppl"}),
    ("FROM wazuh-alerts-* | LIMIT 1", {"language": "esql"}),
    ("DELETE FROM wazuh-alerts-*", {"language": "sql"}),
    # backslash-escaped backtick would hide a join/ml from the string stripper
    ("source=wazuh-alerts-* | fields `a\\`'` | ml action=train | eval z = '1'", {"language": "ppl"}),
    ("source=wazuh-alerts-* | fields `a``b` | head 1", {"language": "ppl"}),
    ("source=wazuh-alerts-* | head 1", {"language": "ppl", "time_field": "timestamp` >= '1970-01-01' or `timestamp"}),
])
def test_queries_refused(query, options):
    with pytest.raises(Refused):
        WazuhConnector().check_query(query, options)


def test_ppl_words_inside_strings_are_not_commands():
    WazuhConnector().check_query("source=wazuh-alerts-* | where rule.description = 'join | kmeans [x]'", {"language": "ppl"})


# ------------------------------------------------------------------ through the engine
def test_dsl_search_default_index_and_time_field(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", '{"query": {"term": {"rule.id": "60106"}}}', "logons", "-24h")
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["rule.id"] == "60106" and out["rows"][0]["agent.name"] == "dc01"
    req = next(r for r in fake.requests if r.url.path.endswith("/_search"))
    assert req.url.path == "/wazuh-alerts-*/_search" and req.headers["authorization"].startswith("Basic ")
    assert "timestamp" in json.dumps(fake.search_body["query"]["bool"]["filter"])


def test_ppl_gets_time_bounds_and_rows(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", "source=wazuh-alerts-* | stats count() by rule.id", "top rules",
                     "2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", options={"language": "ppl"})
    assert out["status"] == "succeeded", out
    assert out["rows"] == [{"rule.id": "60106", "count()": 12}, {"rule.id": "5715", "count()": 3}]
    assert fake.ppl_body == {"query": "source=wazuh-alerts-* | where `timestamp` >= '2026-12-30 00:00:00' and "
                                      "`timestamp` <= '2026-12-31 00:00:00' | stats count() by rule.id"}


def test_ppl_time_field_injection_cannot_reach_the_platform(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", "source=wazuh-alerts-* | head 1", "p", "-1h",
                     options={"language": "ppl", "time_field": "timestamp` >= '1970-01-01' or `timestamp"})
    assert out["status"] == "refused" and fake.ppl_body is None


def test_dashboard_login_keeps_cookie_only_and_proxies(parts, fake):
    c = WazuhConnector()
    conn = {"config": c.validate_config({"url": "https://wzd.test", "mode": "dashboard"})}
    with httpx.Client(transport=httpx.MockTransport(fake.handler)) as http:
        secret = c.sign_in(conn, "basic", {"username": "hunter", "password": "pw1"}, http)
    assert secret == {"type": "cookie", "cookie_name": "security_authentication", "value": "Fe26.wz",
                      "username": "hunter", "obtained_at": secret["obtained_at"]}
    eng, agent, _ = make(parts, fake, mode="dashboard", secret=secret)
    out = eng.submit(agent, "wz", '{"query": {"match_all": {}}}', "p", "-1h")
    assert out["status"] == "succeeded", out
    req = next(r for r in fake.requests if r.url.path == "/api/console/proxy")
    assert req.headers["osd-xsrf"] == "true" and req.headers["cookie"] == "security_authentication=Fe26.wz"


def test_api_lookup_mints_token_once_and_renews_after_401(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", "list_agents", "which agents", tool="lookup", options={"status": "active"})
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["name"] == "dc01" and fake.mints == 1
    eng.submit(agent, "wz", "agent_inventory", "processes on dc01", tool="lookup",
               options={"agent_id": "001", "kind": "processes"})
    assert fake.mints == 1  # cached token reused
    fake.valid_tokens.clear()  # token expired on the server
    out = eng.submit(agent, "wz", "agent_inventory", "again", tool="lookup", options={"agent_id": "001", "kind": "processes"})
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["cmd"] == "powershell -enc AAA" and fake.mints == 2
    api_calls = [r for r in fake.requests if r.url.port == 55000 and r.url.path != "/security/user/authenticate"]
    assert all(r.method == "GET" for r in api_calls)


def test_lookup_args_checked(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", "agent_inventory", "p", tool="lookup", options={"agent_id": "001", "kind": "keys"})
    assert out["status"] in ("failed", "refused") and "kind" in (out.get("error") or out.get("reason") or "")
    out = eng.submit(agent, "wz", "agent_inventory", "p", tool="lookup", options={"agent_id": "../x", "kind": "os"})
    assert out["status"] in ("failed", "refused")


def test_api_lookup_without_api_credentials_says_so(parts, fake):
    eng, agent, _ = make(parts, fake, secret={"type": "basic", "username": "hunter", "password": "pw1"})
    out = eng.submit(agent, "wz", "list_agents", "p", tool="lookup")
    assert out["status"] == "failed" and "server API" in out["error"]


def test_probe_flags_admin_roles(parts, fake):
    c = WazuhConnector()
    eng, agent, conn = make(parts, fake)
    ctx = eng.gateway.context(conn)
    assert c.probe(ctx)["write_capable"] is None
    fake.roles = ["all_access"]
    p = c.probe(ctx)
    assert p["write_capable"] is True and p["identity"] == "hunter"


def test_wazuh_over_mcp_end_to_end(home, fake, monkeypatch):
    """A real MCP client: status shows the connection and its examples; a query, a lookup and an evidence check."""
    import asyncio
    import sys
    import threading
    import time
    import uvicorn
    from mcp import Client
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
    from test_mcp import Bearer, _free_port
    from switchboard.app_state import AppState
    from switchboard.mcp_app import build

    st = AppState.open(home, master_key=b"m" * 32, transport=httpx.MockTransport(fake.handler), wait_seconds=5)
    st.repo.create_case("IR1", "t", "auto", "admin")
    c = st.repo.create_connection("IR1", "wazuh-prod", "wazuh", {"url": "https://wz.test:9200",
                                                                "api_url": "https://wz.test:55000"}, "basic", "admin")
    st.repo.put_credential(c["id"], "basic", {"type": "basic", "username": "hunter", "password": "pw1",
                                              "api_username": "wazuh-ro", "api_password": "pw"}, "admin")
    key = st.repo.create_agent_key("IR1", "claude", "admin")
    app, _ = build(st)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)

    def data(res):
        return res.structured_content if res.structured_content is not None else json.loads(res.content[0].text)

    async def run():
        async with Client(f"http://127.0.0.1:{port}/mcp", auth=Bearer(key)) as cl:
            s = data(await cl.call_tool("status", {"model": "gpt-6.2-sol"}))
            q = data(await cl.call_tool("query", {"connection": "wazuh-prod", "purpose": "top rules", "time_from": "-24h",
                                                  "query": "source=wazuh-alerts-* | stats count() by rule.id",
                                                  "options": {"language": "ppl"}}))
            lk = data(await cl.call_tool("lookup", {"connection": "wazuh-prod", "tool": "list_agents"}))
            ev = data(await cl.call_tool("check_evidence", {"citations": [
                {"query_id": q["query_id"], "row": 0, "fields": {"rule.id": "60106", "count()": 12}}]}))
            return s, q, lk, ev

    try:
        s, q, lk, ev = asyncio.run(run())
    finally:
        srv.should_exit = True
    conn = s["connections"][0]
    assert conn["platform"] == "wazuh" and conn["examples"] and "agent_inventory" in conn["lookups"]
    assert q["status"] == "succeeded" and q["rows"][0]["rule.id"] == "60106"
    assert lk["status"] == "succeeded" and lk["rows"][0]["name"] == "dc01"
    assert ev["ok"] is True


def test_platform_errors_name_wazuh_not_elastic(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "wz", "{\"query\": {\"match_all\": {}}}", "count", "-1h", options={"language": "count"})
    eng.wait("CASE1", out["query_id"], 5)
    err = eng.query_view("CASE1", out["query_id"])["error"]
    assert "Wazuh indexer returned HTTP 404" in err and "Elastic" not in err


def test_dashboard_mode_on_indexer_port_is_refused_with_a_hint():
    with pytest.raises(SwitchboardError, match="9200 is the Wazuh indexer"):
        WazuhConnector().validate_config({"url": "https://wz.test:9200", "mode": "dashboard"})
