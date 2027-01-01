import json

import httpx
import pytest

from fakes import platform_fields

from switchboard.connectors import sentinelone
from switchboard.connectors.sentinelone import SentinelOneConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.util import Refused, SwitchboardError

H = "https://acme.sentinelone.net"
PQ = "dataSource.name='SentinelOne' event.type='Process Creation' | columns src.process.cmdline, endpoint.name"


class FakeS1:
    def __init__(self, polls=1, fail_launch=False, roles=("Viewer",)):
        self.requests: list[httpx.Request] = []
        self.launched: dict | None = None
        self.polls, self.fail_launch, self.roles = polls, fail_launch, list(roles)
        self.deleted = []
        self.tag_seen = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, auth = request.url.path, request.headers.get("authorization", "")
        if path.startswith("/sdl/"):
            if auth != "Bearer tok":
                return httpx.Response(500, json={"message": "Header must start with Bearer"})
        elif auth != "ApiToken tok":
            return httpx.Response(401, json={"errors": [{"code": 4010010, "title": "Unauthorized"}]})
        body = json.loads(request.content) if request.content else None
        if path == "/sdl/v2/api/queries" and request.method == "POST":
            if self.fail_launch:
                return httpx.Response(400, json={"message": "Unknown command 'foo'"})
            self.launched = body
            return httpx.Response(200, json={"id": "q-1", "stepsCompleted": 0, "stepsTotal": 2, "data": None},
                                  headers={"X-Dataset-Query-Forward-Tag": "fwd-7"})
        if path == "/sdl/v2/api/queries/q-1":
            self.tag_seen.append(request.headers.get("x-dataset-query-forward-tag"))
            if request.method == "DELETE":
                self.deleted.append("q-1")
                return httpx.Response(204)
            if self.polls:
                self.polls -= 1
                return httpx.Response(200, json={"id": "q-1", "stepsCompleted": 1, "stepsTotal": 2})
            return httpx.Response(200, json={"id": "q-1", "stepsCompleted": 2, "stepsTotal": 2, "data": {
                "columns": [{"name": "src.process.cmdline"}, {"name": "endpoint.name"}],
                "values": [["powershell -enc AAA", "dc01"], ["vssadmin delete shadows", "fs02"]], "matchCount": 2}})
        if path == "/web/api/v2.1/threats":
            q = dict(request.url.params)
            if q.get("cursor") == "c2":
                return httpx.Response(200, json={"data": [{"id": "t3", "threatInfo": {"threatName": "x.exe"}}],
                                                 "pagination": {"nextCursor": None}})
            return httpx.Response(200, json={"data": [{"id": "t1", "threatInfo": {"threatName": "evil.exe"}},
                                                      {"id": "t2", "threatInfo": {"threatName": "bad.dll"}}],
                                             "pagination": {"nextCursor": "c2"}})
        if path == "/web/api/v2.1/user":
            return httpx.Response(200, json={"data": {"email": "ir@acme.test", "scopeRoles": [
                {"roleName": r} for r in self.roles], "lowestRole": self.roles[0]}})
        return httpx.Response(404, json={"errors": [{"title": f"no route {request.method} {path}"}]})


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setattr(sentinelone, "POLL_SECONDS", 0.01)
    return FakeS1()


def make(parts, fake, cfg=None):
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    c = repo.create_connection("CASE1", "s1", "sentinelone", cfg or {"url": H, "account_ids": "111, 222"},
                               "api_token", "admin")
    repo.put_credential(c["id"], "api_token", {"type": "api_token", "value": "tok"}, "admin")
    eng = Engine(repo, Gateway(repo, httpx.MockTransport(fake.handler)), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent, repo.get_connection("CASE1", "s1")


def test_config_validation():
    c = SentinelOneConnector()
    cfg = c.validate_config({"url": "https://acme.sentinelone.net/", "account_ids": "111, 222"})
    assert cfg["url"] == H and cfg["account_ids"] == ["111", "222"] and c.base_hosts(cfg) == {"acme.sentinelone.net"}
    for bad in ({"url": "http://acme.sentinelone.net"}, {"url": "https://acme.sentinelone.net/x?y"},
                {"url": H, "account_ids": "12; DROP"}):
        with pytest.raises(SwitchboardError):
            c.validate_config(bad)


def test_allow_list_reads_only():
    c = SentinelOneConnector()
    launch = {"queryType": "PQ", "tenant": False, "accountIds": ["1"], "startTime": "a", "endTime": "b",
              "queryPriority": "LOW", "pq": {"query": "x", "resultType": "TABLE"}}
    assert c.check_http("POST", f"{H}/sdl/v2/api/queries", None, launch) == "lrq.launch"
    assert c.check_http("GET", f"{H}/sdl/v2/api/queries/q-1", {"lastStepSeen": 1}, None) == "lrq.poll"
    assert c.check_http("DELETE", f"{H}/sdl/v2/api/queries/q-1", None, None) == "lrq.finish"
    assert c.check_http("GET", f"{H}/web/api/v2.1/threats", {"limit": 100, "cursor": "c"}, None) == "threats"
    assert c.check_http("GET", f"{H}/web/api/v2.1/user", None, None) == "user"
    for method, url, params, body in [
        ("POST", f"{H}/sdl/v2/api/queries", None, {**launch, "queryType": "LOG", "extra": 1}),
        ("POST", f"{H}/web/api/v2.1/agents/actions/disconnect", None, {"filter": {}}),
        ("POST", f"{H}/web/api/v2.1/threats/mitigate/kill", None, {"filter": {}}),
        ("POST", f"{H}/web/api/v2.1/remote-scripts/execute", None, {}),
        ("GET", f"{H}/web/api/v2.1/agents/passphrases", None, None),
        ("GET", f"{H}/web/api/v2.1/threats", {"limit": 1, "saveFilter": "x"}, None),
        ("POST", f"{H}/sdl/v2/api/datatables", None, {}),
        ("GET", f"{H}/web/api/v2.1/threats?limit=1", None, None),
        ("GET", f"http://acme.sentinelone.net/web/api/v2.1/threats", None, None),
    ]:
        with pytest.raises(Refused):
            c.check_http(method, url, params, body)


def test_query_guard_refuses_savelookup():
    c = SentinelOneConnector()
    c.check_query(PQ, {})
    c.check_query("event.type='File Creation' tgt.file.path contains 'savelookup'", {})  # inside a string
    for q in ("  ", "event.type='x' | savelookup 'mytable'", "event.type='x' | SaveLookup t"):
        with pytest.raises(Refused):
            c.check_query(q, {})
    with pytest.raises(Refused):
        c.check_query(PQ, {"priority": "HIGH"})


def test_powerquery_launch_poll_results_and_finish(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "s1", PQ, "encoded powershell", "2026-12-31T00:00:00Z", "2026-12-31T06:00:00Z")
    assert out["status"] == "succeeded", out
    assert platform_fields(out["rows"]) == [{"src.process.cmdline": "powershell -enc AAA", "endpoint.name": "dc01"},
                           {"src.process.cmdline": "vssadmin delete shadows", "endpoint.name": "fs02"}]
    assert fake.launched == {"queryType": "PQ", "tenant": False, "accountIds": ["111", "222"],
                             "startTime": "2026-12-31T00:00:00Z", "endTime": "2026-12-31T06:00:00Z",
                             "queryPriority": "LOW", "pq": {"query": PQ, "resultType": "TABLE"}}
    assert fake.deleted == ["q-1"] and set(fake.tag_seen) == {"fwd-7"}  # the routing tag goes back on every call


def test_failed_launch_names_sentinelone(parts, fake):
    fake.fail_launch = True
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "s1", "event.type='x' | foo", "bad", "-1h")
    assert out["status"] == "failed" and "SentinelOne returned HTTP 400" in out["error"] and "foo" in out["error"]


def test_no_accounts_means_tenant_scope(parts, fake):
    eng, agent, _ = make(parts, fake, {"url": H})
    eng.submit(agent, "s1", PQ, "p", "-1h")
    assert fake.launched["tenant"] is True and "accountIds" not in fake.launched


def test_threats_lookup_follows_cursor_up_to_limit(parts, fake):
    eng, agent, _ = make(parts, fake)
    out = eng.submit(agent, "s1", "threats", "recent threats", tool="lookup",
                     options={"limit": 3, "createdAt__gte": "2026-12-30T00:00:00Z"})
    assert out["status"] == "succeeded", out
    assert [r["threatInfo.threatName"] for r in out["rows"]] == ["evil.exe", "bad.dll", "x.exe"]
    out = eng.submit(agent, "s1", "threats", "bad arg", tool="lookup", options={"mitigate": "kill"})
    assert out["status"] in ("failed", "refused")


def test_probe_reads_roles(parts, fake):
    eng, agent, conn = make(parts, fake)
    ctx = eng.gateway.context(conn)
    p = SentinelOneConnector().probe(ctx)
    assert p["write_capable"] is False and p["identity"] == "ir@acme.test"
    fake.roles = ["IR Team"]
    assert SentinelOneConnector().probe(ctx)["write_capable"] is True


def test_console_login_keeps_token_and_expiry():
    import base64
    claims = base64.urlsafe_b64encode(json.dumps({"exp": 1899999999}).encode()).decode().rstrip("=")
    jwt = f"eyJhbGciOiJIUzI1NiJ9.{claims}.sig"

    def handler(request):
        body = json.loads(request.content)
        if request.url.path == "/web/api/v2.1/users/login" and body == {"username": "ir@acme.test", "password": "pw"}:
            return httpx.Response(200, json={"data": {"token": jwt}})
        return httpx.Response(401, json={"errors": [{"title": "Unauthorized"}]})

    c = SentinelOneConnector()
    conn = {"config": c.validate_config({"url": H}), "caller": None}
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        cred = c.sign_in(conn, "console_login", {"username": "ir@acme.test", "password": "pw"}, http)
        assert cred == {"type": "login_token", "value": jwt, "username": "ir@acme.test", "expires_at": 1899999999.0}
        assert c.auth(cred, conn).headers["Authorization"] == f"Token {jwt}"
        assert c.auth(cred, conn, "sdl").headers["Authorization"] == f"Bearer {jwt}"
        with pytest.raises(SwitchboardError):
            c.sign_in(conn, "console_login", {"username": "ir@acme.test", "password": "bad"}, http)


def test_lookups_stay_inside_the_configured_accounts(parts, fake):
    eng, agent, _ = make(parts, fake)  # configured for accounts 111 and 222
    out = eng.submit(agent, "s1", "threats", "threats", tool="lookup", options={"limit": 1})
    assert out["status"] == "succeeded", out
    assert fake.requests[-1].url.params["accountIds"] == "111,222"
    out = eng.submit(agent, "s1", "threats", "threats", tool="lookup", options={"limit": 1, "accountIds": "222"})
    assert out["status"] == "succeeded" and fake.requests[-1].url.params["accountIds"] == "222"
    out = eng.submit(agent, "s1", "threats", "other customer", tool="lookup", options={"accountIds": "999"})
    assert out["status"] in ("failed", "refused") and "999" in (out.get("error") or out.get("reason") or "")
