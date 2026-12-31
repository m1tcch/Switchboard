import json
import os
import stat

import pytest

from sentinel_harness import auth
from sentinel_harness.audit import verify_chain
from sentinel_harness.case import CaseError, Investigation
from sentinel_harness.config import Policy, Tenant, Workspace
from sentinel_harness.gateway import GatewayRefused, ReadOnlyGateway, match_route
from sentinel_harness.kql_guard import KqlRejected, check_kql, check_timespan
from sentinel_harness.service import HarnessError, InvestigationService
from sentinel_harness.useragent import BROWSER_USER_AGENT

TID = "11111111-1111-1111-1111-111111111111"
WSID = "22222222-2222-2222-2222-222222222222"
SUB = "33333333-3333-3333-3333-333333333333"


@pytest.fixture
def tenant():
    return Tenant("t1", TID, "44444444-4444-4444-4444-444444444444", workspaces={
        "main": Workspace("main", WSID, SUB, "rg", "law")})


# ------------------------------------------------------------------ fakes
class FakeTokens:
    def token(self, resource):
        return "tok", auth.Identity("analyst@corp.com", "oid-1", TID, "Analyst", "app")


class Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body
        self.headers = {"request-id": "req-1"}
        self.content = json.dumps(body).encode()
        self.text = json.dumps(body)

    def json(self):
        return self._body


class FakeSession:
    def __init__(self):
        self.calls = []

    def request(self, method, url, headers=None, json=None, params=None, timeout=None):
        self.calls.append({"method": method, "url": url, "headers": headers, "json": json})
        if "runHuntingQuery" in url:
            return Resp(200, {"schema": [], "results": [
                {"Timestamp": "2026-12-01T10:00:00Z", "AccountUpn": "bob@corp.com", "Count": 5},
                {"Timestamp": "2026-12-01T11:00:00Z", "AccountUpn": "eve@corp.com", "Count": 2}]})
        if "loganalytics" in url:
            return Resp(200, {"tables": [{"name": "PrimaryResult",
                                          "columns": [{"name": "IP"}, {"name": "n"}],
                                          "rows": [["10.0.0.1", 3]]}]})
        if url.endswith("/incidents"):
            return Resp(200, {"value": [{"name": "inc-guid", "properties": {"title": "Bad", "severity": "High"}}]})
        return Resp(404, {"error": "nope"})


@pytest.fixture
def svc(tmp_path, tenant):
    Investigation.create(tmp_path, "CASE-1", "Test case", tenant)
    inv = Investigation(tmp_path, "CASE-1", channel="mcp")
    s = InvestigationService(inv, Policy(), tokens=FakeTokens())
    s.gateway._session = FakeSession()
    return s


def cli_inv(tmp_path):
    return Investigation(tmp_path, "CASE-1", channel="cli")


# ------------------------------------------------------------------ KQL guard
@pytest.mark.parametrize("q", [
    ".drop table Foo",
    "// comment\n.set-or-append T <| print 1",
    "print 1;\n.show tables",
    "externaldata(x:string)[@'https://evil/x.csv']",
    "T | evaluate http_request('https://evil')",
    "T | evaluate python(typeof(*), 'import os')",
    "T | evaluate sql_request('Server=x', 'select 1')",
])
def test_kql_blocked(q):
    with pytest.raises(KqlRejected):
        check_kql(q)


@pytest.mark.parametrize("q", [
    "DeviceProcessEvents | where Timestamp > ago(1d) | take 10",
    "SigninLogs | where UserPrincipalName == '.drop table x' | take 5",   # inside a string
    "T | where Url has 'externaldata'  // externaldata in comment",
    "T | extend x = 1.5 | project x",
])
def test_kql_allowed(q):
    assert check_kql(q) == q


def test_timespan():
    assert check_timespan("P7D") == "P7D"
    assert check_timespan("2026-12-01T00:00:00Z/2026-12-02T00:00:00Z")
    with pytest.raises(KqlRejected):
        check_timespan("7 days")


# ------------------------------------------------------------------ gateway
@pytest.mark.parametrize("method,url", [
    ("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery"),
    ("GET", "https://graph.microsoft.com/v1.0/security/incidents/123"),
    ("POST", f"https://api.loganalytics.io/v1/workspaces/{WSID}/query"),
    ("GET", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents"),
    ("POST", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents/abc/alerts"),
])
def test_gateway_allows_reads(method, url):
    match_route(method, url)


@pytest.mark.parametrize("method,url", [
    ("PATCH", "https://graph.microsoft.com/v1.0/security/incidents/123"),
    ("POST", "https://graph.microsoft.com/v1.0/security/incidents/123/comments"),
    ("PUT", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents/abc"),
    ("DELETE", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents/abc"),
    ("PUT", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents/abc/comments/c1"),
    ("POST", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law/providers/Microsoft.SecurityInsights/incidents/abc/runPlaybook"),
    ("GET", "https://graph.microsoft.com/v1.0/users"),
    ("GET", "http://graph.microsoft.com/v1.0/security/incidents"),
    ("POST", "https://evil.example.com/v1.0/security/runHuntingQuery"),
])
def test_gateway_refuses_everything_else(method, url):
    with pytest.raises(GatewayRefused):
        match_route(method, url)


def test_gateway_refusal_is_audited_and_no_token_used():
    events, tokens = [], []
    gw = ReadOnlyGateway(lambda r: tokens.append(r) or ("t", None), lambda e, d: events.append(e),
                         session=FakeSession())
    with pytest.raises(GatewayRefused):
        gw.request("DELETE", "https://graph.microsoft.com/v1.0/security/incidents/1")
    assert events == ["http.refused"] and tokens == []


# ------------------------------------------------------------------ token policy
def test_token_scope_policy(tenant):
    ok = {"tid": TID, "scp": "ThreatHunting.Read.All SecurityIncident.Read.All"}
    auth.check_token_policy(auth.GRAPH, ok, tenant, strict=True)
    with pytest.raises(auth.AuthError):
        auth.check_token_policy(auth.GRAPH, {"tid": TID, "scp": "SecurityIncident.ReadWrite.All"}, tenant, True)
    with pytest.raises(auth.AuthError):  # forbidden even when not strict
        auth.check_token_policy(auth.GRAPH, {"tid": TID, "scp": "SentinelPlatform.DelegatedAccess"}, tenant, False)
    with pytest.raises(auth.AuthError):  # wrong tenant
        auth.check_token_policy(auth.GRAPH, {"tid": "other", "scp": "ThreatHunting.Read.All"}, tenant, True)
    with pytest.raises(auth.AuthError):  # app-only token
        auth.check_token_policy(auth.GRAPH, {"tid": TID, "roles": ["x"]}, tenant, True)


# ------------------------------------------------------------------ service + audit
def test_query_is_fully_logged_with_browser_ua(svc):
    out = svc.run_hunting_query("DeviceLogonEvents | take 2", purpose="scope logons")
    assert out["evidence_id"] == "E-0001" and out["row_count"] == 2
    events = [e["event"] for e in svc.inv.audit.entries()]
    assert events[-4:] == ["hunting.requested", "http.request", "evidence.created", "hunting.completed"]
    call = svc.gateway._session.calls[-1]
    assert call["headers"]["User-Agent"] == BROWSER_USER_AGENT
    assert "claude" not in call["headers"]["User-Agent"].lower()
    http = [e for e in svc.inv.audit.entries() if e["event"] == "http.request"][-1]
    assert http["data"]["user_agent"] == BROWSER_USER_AGENT
    assert http["data"]["identity"]["upn"] == "analyst@corp.com"


def test_refused_query_is_logged(svc):
    with pytest.raises(HarnessError):
        svc.run_log_analytics_query(".drop table SigninLogs", purpose="x")
    assert svc.inv.audit.entries()[-1]["event"] == "loganalytics.refused"
    assert svc.gateway._session.calls == []


def test_purpose_required(svc):
    with pytest.raises(HarnessError):
        svc.run_hunting_query("T | take 1", purpose="  ")


def test_la_and_incidents(svc):
    out = svc.run_log_analytics_query("SigninLogs | summarize n=count() by IP", purpose="ips")
    assert out["rows"][0]["IP"] == "10.0.0.1"
    inc = svc.list_incidents(purpose="triage")
    assert inc["rows"][0]["title"] == "Bad"


def test_strict_policy_requires_hypothesis(tmp_path, tenant):
    Investigation.create(tmp_path, "CASE-1", "t", tenant)
    inv = Investigation(tmp_path, "CASE-1", channel="mcp")
    s = InvestigationService(inv, Policy(require_approved_hypothesis_for_queries=True), tokens=FakeTokens())
    s.gateway._session = FakeSession()
    with pytest.raises(HarnessError):
        s.run_hunting_query("T | take 1", purpose="p")


# ------------------------------------------------------------------ workflow
def test_full_workflow(svc, tmp_path):
    hid = svc.inv.propose_hypothesis("bob was compromised", "5 logons", None)
    # Claude cannot approve
    with pytest.raises(CaseError):
        svc.inv.analyst_decide_hypothesis(hid, True, "", None)
    # Not usable before approval
    with pytest.raises(HarnessError, match="not 'approved'"):
        svc.run_hunting_query("T | take 1", purpose="p", hypothesis_id=hid)
    # A forged approval written via the MCP channel is ignored on replay
    svc.inv.audit.append("hypothesis.approved", {"id": hid})
    assert svc.inv.state().hypotheses[hid].status == "proposed"

    cli_inv(tmp_path).analyst_decide_hypothesis(hid, True, "go", None)
    out = svc.run_hunting_query("T | take 2", purpose="test", hypothesis_id=hid)
    eid = out["evidence_id"]

    # wrong value -> rejected and logged
    with pytest.raises(CaseError, match="not"):
        svc.inv.record_finding(hid, "bob had 9 logons",
                               [{"evidence_id": eid, "row": 0, "fields": {"Count": 9}}], None)
    assert svc.inv.audit.entries()[-1]["event"] == "finding.refused"
    # no fields / bad row / unknown evidence
    for bad in ([], [{"evidence_id": eid, "row": 0, "fields": {}}],
                [{"evidence_id": eid, "row": 99, "fields": {"Count": 5}}],
                [{"evidence_id": "E-0999", "row": 0, "fields": {"Count": 5}}]):
        with pytest.raises(CaseError):
            svc.inv.record_finding(hid, "x", bad, None)

    fid = svc.inv.record_finding(hid, "bob had 5 logons",
                                 [{"evidence_id": eid, "row": 0,
                                   "fields": {"AccountUpn": "bob@corp.com", "Count": "5"}}], None)
    with pytest.raises(CaseError):
        svc.inv.propose_conclusion(hid, "supported", "s", [], None)
    svc.inv.propose_conclusion(hid, "supported", "bob compromised", [fid], None)
    with pytest.raises(CaseError):
        svc.inv.analyst_decide_conclusion(hid, True, "", None)
    cli_inv(tmp_path).analyst_decide_conclusion(hid, True, "agreed", None)
    h = svc.inv.state().hypotheses[hid]
    assert h.status == "concluded" and h.verdict == "supported"
    ok, problems = svc.inv.verify()
    assert ok, problems


def test_disputed_finding_cannot_support_conclusion(svc, tmp_path):
    hid = svc.inv.propose_hypothesis("h", "r", None)
    cli_inv(tmp_path).analyst_decide_hypothesis(hid, True, "", None)
    eid = svc.run_hunting_query("T", purpose="p", hypothesis_id=hid)["evidence_id"]
    fid = svc.inv.record_finding(hid, "f", [{"evidence_id": eid, "row": 1, "fields": {"Count": 2}}], None)
    cli_inv(tmp_path).analyst_review_finding(fid, "disputed", "wrong", None)
    with pytest.raises(CaseError):
        svc.inv.propose_conclusion(hid, "supported", "s", [fid], None)


# ------------------------------------------------------------------ tamper evidence
def test_audit_tamper_detected(svc):
    svc.run_hunting_query("T", purpose="p")
    path = svc.inv.audit.path
    lines = path.read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[1])
    e["data"]["purpose"] = "edited"
    lines[1] = json.dumps(e)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, problems = verify_chain(path)
    assert not ok and any("altered" in p for p in problems)


def test_deleted_audit_line_detected(svc):
    svc.run_hunting_query("T", purpose="p")
    path = svc.inv.audit.path
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[2]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not verify_chain(path)[0]


def test_evidence_tamper_and_planting_detected(svc):
    eid = svc.run_hunting_query("T", purpose="p")["evidence_id"]
    p = svc.inv.evidence.root / f"{eid}.json"
    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["rows"][0]["Count"] = 500
    p.write_text(json.dumps(doc), encoding="utf-8")
    (svc.inv.evidence.root / "E-0042.json").write_text(json.dumps(doc), encoding="utf-8")
    ok, problems = svc.inv.verify()
    assert not ok
    assert any(eid in x for x in problems) and any("planted" in x for x in problems)


def test_evidence_files_are_read_only(svc):
    eid = svc.run_hunting_query("T", purpose="p")["evidence_id"]
    mode = os.stat(svc.inv.evidence.root / f"{eid}.json").st_mode
    assert not mode & stat.S_IWRITE
