import base64
import json

import httpx
import pytest

from fakes import platform_fields

from switchboard.connectors import sentinel as sn
from switchboard.connectors.kql import KqlRejected, check_kql
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.util import AuthRequired, Refused

TID = "11111111-1111-1111-1111-111111111111"
WSID = "22222222-2222-2222-2222-222222222222"
SUB = "33333333-3333-3333-3333-333333333333"
ARMWS = (f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/"
         "Microsoft.OperationalInsights/workspaces/law")
INC = f"{ARMWS}/providers/Microsoft.SecurityInsights/incidents"
CFG = {"tenant_id": TID, "workspace_id": WSID, "subscription_id": SUB, "resource_group": "rg",
       "workspace_name": "law"}


def jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'none'})}.{enc(claims)}.sig"


DELEGATED = {"tid": TID, "scp": "user_impersonation", "upn": "analyst@contoso.com", "oid": "o1", "appid": "a1"}


# ------------------------------------------------------------------ guards (ported)
@pytest.mark.parametrize("q", [
    ".drop table Foo",
    "// comment\n.set-or-append T <| print 1",
    "print 1;\n.show tables",
    "externaldata(x:string)[@'https://evil/x.csv']",
    "T | evaluate http_request('https://evil')",
    "T | evaluate python(typeof(*), 'import os')",
    "T | evaluate sql_request('Server=x', 'select 1')",
    "workspace('other-ws').SecurityEvent | take 10",
    "union SigninLogs, app('x').requests",
    "cluster('c').database('d').T | take 1",
    "adx('https://c.kusto.windows.net/db').T",
    "arg('').Resources | take 1",
])
def test_kql_blocked(q):
    with pytest.raises(KqlRejected):
        check_kql(q)


@pytest.mark.parametrize("q", [
    "DeviceProcessEvents | where Timestamp > ago(1d) | take 10",
    "SigninLogs | where UserPrincipalName == '.drop table x' | take 5",
    "T | where Url has 'externaldata'  // externaldata in comment",
    "T | extend x = 1.5 | project x",
])
def test_kql_allowed(q):
    assert check_kql(q) == q


C = sn.SentinelConnector()


@pytest.mark.parametrize("method,url", [
    ("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery"),
    ("GET", "https://graph.microsoft.com/v1.0/security/incidents/123"),
    ("POST", f"https://api.loganalytics.io/v1/workspaces/{WSID}/query"),
    ("GET", f"https://api.loganalytics.io/v1/workspaces/{WSID}/metadata"),
    ("GET", INC),
    ("POST", f"{INC}/abc/alerts"),
    ("GET", f"{ARMWS}/tables"),
])
def test_routes_allow_reads(method, url):
    assert C.check_http(method, url, None, None)


@pytest.mark.parametrize("method,url", [
    ("PATCH", "https://graph.microsoft.com/v1.0/security/incidents/123"),
    ("POST", "https://graph.microsoft.com/v1.0/security/incidents/123/comments"),
    ("PUT", f"{INC}/abc"),
    ("DELETE", f"{INC}/abc"),
    ("PUT", f"{INC}/abc/comments/c1"),
    ("POST", f"{INC}/abc/runPlaybook"),
    ("PUT", f"{ARMWS}/tables/SigninLogs"),
    ("GET", "https://graph.microsoft.com/v1.0/users"),
    ("GET", "http://graph.microsoft.com/v1.0/security/incidents"),
    ("POST", "https://evil.example.com/v1.0/security/runHuntingQuery"),
])
def test_routes_refuse_everything_else(method, url):
    with pytest.raises(Refused):
        C.check_http(method, url, None, None)


def test_control_command_refused_by_check_query():
    with pytest.raises(Refused):
        C.check_query(".drop table x", {})
    with pytest.raises(Refused):
        C.check_query("T | take 1", {"api": "something"})


# ------------------------------------------------------------------ token policy
def test_wrong_tenant_token_refused():
    with pytest.raises(AuthRequired):
        sn.check_token_policy(sn.GRAPH, {"tid": "other", "scp": "ThreatHunting.Read.All"}, TID, True, False)


def test_forbidden_scope_refused_even_when_not_strict():
    with pytest.raises(AuthRequired):
        sn.check_token_policy(sn.GRAPH, {"tid": TID, "scp": "SentinelPlatform.DelegatedAccess"}, TID, False, False)


def test_app_only_token_refused_for_device():
    with pytest.raises(AuthRequired):
        sn.check_token_policy(sn.GRAPH, {"tid": TID, "roles": ["x"]}, TID, True, False)


def test_app_only_token_ok_for_client():
    assert sn.check_token_policy(sn.GRAPH, {"tid": TID, "roles": ["ThreatHunting.Read.All"]}, TID, True, True) == []


def test_shared_client_broad_scopes_warn():
    w = sn.check_token_policy(sn.GRAPH, {"tid": TID, "scp": "SecurityIncident.ReadWrite.All"}, TID, False, False)
    assert w and "beyond the read-only set" in w[0]


# ------------------------------------------------------------------ through the engine
class FakeAzure:
    def __init__(self, tables=None):
        self.requests = []
        self.tables = tables or [{"name": "SigninLogs", "properties": {"plan": "Analytics"}},
                                 {"name": "AADNonInteractiveUserSignInLogs", "properties": {"plan": "Basic"}}]

    def handler(self, req: httpx.Request):
        self.requests.append(req)
        p = req.url.path
        if p.endswith("/query"):
            return httpx.Response(200, json={"tables": [{"name": "PrimaryResult",
                                                         "columns": [{"name": "User"}, {"name": "n"}],
                                                         "rows": [["alice", 3]]}]})
        if p.endswith("/runHuntingQuery"):
            return httpx.Response(200, json={"schema": [{"name": "DeviceName"}], "results": [{"DeviceName": "pc1"}]})
        if p.endswith("/tables"):
            return httpx.Response(200, json={"value": self.tables})
        if p.endswith("/metadata"):
            return httpx.Response(200, json={"tables": [{"name": "SigninLogs", "timespanColumn": "TimeGenerated"}]})
        if p.endswith("/incidents"):
            return httpx.Response(200, json={"value": [{"name": "inc1", "properties": {"title": "Bad", "severity": "High"}}]})
        return httpx.Response(404, json={"error": "nope"})


@pytest.fixture
def env(parts, monkeypatch):
    fake = FakeAzure()
    monkeypatch.setattr(sn.SentinelConnector, "_token",
                        lambda self, cred, connection, resource: (jwt(DELEGATED), None))
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    conn = repo.create_connection("CASE1", "az", "sentinel", CFG, "oauth_device", "admin")
    repo.put_credential(conn["id"], "oauth_device", {"type": "msal_public", "client_id": "x", "cache": "{}"}, "admin")
    eng = Engine(repo, Gateway(repo, httpx.MockTransport(fake.handler)), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent, fake


def test_timespan_from_time_range(env):
    eng, agent, fake = env
    out = eng.submit(agent, "az", "SigninLogs | take 5", "signins", time_from="2026-12-30T00:00:00Z",
                     time_to="2026-12-31T00:00:00Z")
    assert out["status"] == "succeeded", out
    body = json.loads([r for r in fake.requests if r.url.path.endswith("/query")][-1].content)
    assert body["timespan"] == "2026-12-30T00:00:00Z/2026-12-31T00:00:00Z"
    assert platform_fields(out["rows"]) == [{"User": "alice", "n": 3}]
    assert fake.requests[-1].headers["authorization"].startswith("Bearer ")


def test_hunting_query(env):
    eng, agent, fake = env
    out = eng.submit(agent, "az", "DeviceInfo | take 1", "devices", time_from="-1d", options={"api": "hunting"})
    body = json.loads(fake.requests[-1].content)
    assert body["Query"] == "DeviceInfo | take 1" and "/" in body["Timespan"]
    assert platform_fields(out["rows"]) == [{"DeviceName": "pc1"}]


def test_basic_table_is_costly(env):
    eng, agent, fake = env
    out = eng.submit(agent, "az", "AADNonInteractiveUserSignInLogs | take 5", "p")
    assert out["status"] == "pending_approval" and "costly" in out["message"]
    assert not any(r.url.path.endswith("/query") for r in fake.requests)
    assert eng.submit(agent, "az", "SigninLogs | take 5", "p")["status"] == "succeeded"


def test_list_incidents_and_describe(env):
    eng, agent, fake = env
    out = eng.submit(agent, "az", "list_incidents", "triage", tool="lookup", options={"top": 10})
    assert out["rows"][0]["title"] == "Bad" and out["rows"][0]["name"] == "inc1"
    out = eng.submit(agent, "az", "tables", "schema", tool="describe")
    assert out["rows"][0]["name"] == "SigninLogs"


def test_device_flow_pending_returns_code(monkeypatch):
    class FakeApp:
        def __init__(self, client_id, authority=None, token_cache=None, http_client=None):
            self.client_id = client_id

        def initiate_device_flow(self, scopes):
            return {"user_code": "ABCD-1234", "verification_uri": "https://microsoft.com/devicelogin",
                    "message": "Go sign in", "expires_at": 9999999999, "device_code": "SECRET-DEVICE-CODE"}
    monkeypatch.setattr(sn.msal, "PublicClientApplication", FakeApp)
    conn = {"config": C.validate_config(CFG), "caller": {}}
    out = C.sign_in(conn, "oauth_device", {}, None)
    pend = out["pending"]
    assert pend["user_code"] == "ABCD-1234" and pend["verification_uri"].startswith("https://")
    assert "SECRET-DEVICE-CODE" not in json.dumps(pend["display"])  # what the UI may show
