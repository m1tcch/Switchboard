import json
import time
from urllib.parse import parse_qs

import httpx
import pytest

from switchboard import gateway
from switchboard.connectors import crowdstrike
from switchboard.connectors.crowdstrike import CrowdStrikeConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.util import AuthRequired, Refused, SwitchboardError

H = "https://api.eu-1.crowdstrike.com"
JOBS = "/humio/api/v1/repositories/search-all/queryjobs"
EVENTS = [{"@timestamp": 1767261600000, "ComputerName": "dc01", "CommandLine": "powershell -enc AAA"},
          {"@timestamp": 1767261700000, "ComputerName": "fs02", "CommandLine": "vssadmin delete shadows"}]


class FakeFalcon:
    def __init__(self, fail_job=False, polls_before_done=1):
        self.requests: list[httpx.Request] = []
        self.tokens = 0
        self.valid = set()
        self.started: dict | None = None
        self.fail_job, self.polls_left = fail_job, polls_before_done
        self.deleted = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/oauth2/token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if form.get("client_id") != "cid" or form.get("client_secret") != "sek":
                return httpx.Response(401, json={"errors": [{"code": 401, "message": "access denied"}]})
            self.tokens += 1
            tok = f"tok{self.tokens}"
            self.valid.add(tok)
            return httpx.Response(201, json={"access_token": tok, "token_type": "bearer", "expires_in": 1799,
                                             "scope": form.get("scope_hint", "")})
        if request.headers.get("authorization", "")[7:] not in self.valid:
            return httpx.Response(401, json={"errors": [{"code": 401, "message": "access denied, invalid bearer token"}]})
        body = json.loads(request.content) if request.content else None
        if path == JOBS and request.method == "POST":
            self.started = body
            return httpx.Response(200, json={"id": "job-1", "hashedQueryOnView": "h"})
        if path == f"{JOBS}/job-1" and request.method == "GET":
            if self.fail_job:
                return httpx.Response(400, json={"errors": [{"message": "Unknown function: foo"}]})
            if self.polls_left:
                self.polls_left -= 1
                return httpx.Response(200, json={"done": False, "cancelled": False, "events": [],
                                                 "metaData": {"pollAfter": 10}})
            return httpx.Response(200, json={"done": True, "cancelled": False, "events": EVENTS,
                                             "metaData": {"eventCount": 2, "fieldOrder": ["@timestamp", "ComputerName",
                                                                                          "CommandLine"],
                                                          "processedEvents": 90210, "isAggregate": False}})
        if path == f"{JOBS}/job-1" and request.method == "DELETE":
            self.deleted.append("job-1")
            return httpx.Response(204)
        if path == "/alerts/queries/alerts/v2":
            return httpx.Response(200, json={"meta": {}, "resources": ["cid:ind:a1"], "errors": []})
        if path == "/alerts/entities/alerts/v2":
            return httpx.Response(200, json={"resources": [{"composite_id": i, "severity": 70, "tactic": "Execution",
                                                            "device": {"hostname": "dc01"}}
                                                           for i in body["composite_ids"]]})
        if path == "/devices/queries/devices/v1":
            return httpx.Response(200, json={"resources": ["aid1", "aid2"]})
        if path == "/devices/entities/devices/v2":
            return httpx.Response(200, json={"resources": [{"device_id": i, "hostname": f"h-{i}", "os_version": "Win11"}
                                                           for i in body["ids"]]})
        return httpx.Response(404, json={"errors": [{"message": f"no route {request.method} {path}"}]})


@pytest.fixture
def fake(monkeypatch):
    f = FakeFalcon()
    monkeypatch.setattr(crowdstrike, "TOKEN_TRANSPORT", httpx.MockTransport(f.handler))
    monkeypatch.setattr(crowdstrike, "POLL_SECONDS", 0.01)
    return f


def make(parts, fake):
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    c = repo.create_connection("CASE1", "cs", "crowdstrike", {"cloud": "eu-1"}, "oauth_client", "admin")
    repo.put_credential(c["id"], "oauth_client", {"type": "oauth_client", "client_id": "cid", "client_secret": "sek"},
                        "admin")
    eng = Engine(repo, Gateway(repo, httpx.MockTransport(fake.handler)), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent


# ------------------------------------------------------------------ config and guard
def test_config_clouds_and_validation():
    c = CrowdStrikeConnector()
    assert c.base_hosts(c.validate_config({"cloud": "eu-1"})) == {"api.eu-1.crowdstrike.com"}
    assert c.base_hosts(c.validate_config({})) == {"api.crowdstrike.com"}
    assert c.base_hosts(c.validate_config({"cloud": "us-gov-1"})) == {"api.laggar.gcw.crowdstrike.com"}
    assert c.validate_config({})["repository"] == "search-all"
    for bad in ({"cloud": "mars-1"}, {"repository": "a/b"}, {"member_cid": "x y"}):
        with pytest.raises(SwitchboardError):
            c.validate_config(bad)


def test_allow_list_reads_only():
    c = CrowdStrikeConnector()
    start = {"queryString": "#event_simpleName=ProcessRollup2", "start": "1", "end": "2", "isLive": False}
    assert c.check_http("POST", f"{H}{JOBS}", None, start) == "ngsiem.start"
    assert c.check_http("GET", f"{H}{JOBS}/job-1", None, None) == "ngsiem.poll"
    assert c.check_http("DELETE", f"{H}{JOBS}/job-1", None, None) == "ngsiem.stop"
    assert c.check_http("GET", f"{H}/alerts/queries/alerts/v2", {"filter": "severity:>50", "limit": 10}, None) == \
        "alerts.query"
    assert c.check_http("POST", f"{H}/alerts/entities/alerts/v2", None, {"composite_ids": ["a"]}) == "alerts.get"
    assert c.check_http("POST", f"{H}/devices/entities/devices/v2", None, {"ids": ["a"]}) == "hosts.get"
    for method, url, params, body in [
        ("POST", f"{H}{JOBS}", None, {**start, "isLive": True}),  # a live query keeps running on the tenant
        ("POST", f"{H}{JOBS}", None, {**start, "arguments": {"x": 1}}),
        ("POST", f"{H}/humio/api/v1/repositories/search-all/files", None, {}),
        ("PATCH", f"{H}/alerts/entities/alerts/v3", None, {"composite_ids": ["a"], "action_parameters": []}),
        ("POST", f"{H}/devices/entities/devices-actions/v2", {"action_name": "contain"}, {"ids": ["a"]}),
        ("POST", f"{H}/real-time-response/entities/sessions/v1", None, {"device_id": "a"}),
        ("POST", f"{H}/devices/entities/devices/v2", None, {"ids": ["a"], "tags": ["x"]}),
        ("GET", f"{H}/alerts/queries/alerts/v2", {"filter": "x", "action": "y"}, None),
        ("GET", f"{H}/alerts/queries/alerts/v2?filter=x", None, None),
        ("GET", f"{H}/policy/combined/prevention/v1", None, None),
        ("GET", f"http://api.eu-1.crowdstrike.com{JOBS}/job-1", None, None),
        ("GET", f"{H}/humio/api/v1/repositories/search-all/queryjobs/../files", None, None),
    ]:
        with pytest.raises(Refused):
            c.check_http(method, url, params, body)


def test_query_guard_and_costly():
    c = CrowdStrikeConnector()
    c.check_query("#event_simpleName=ProcessRollup2 | CommandLine=/-enc/i", {"repository": "investigate_view"})
    for q, opts in (("  ", {}), ("x=1", {"repository": "../x"}), ("x=1", {"isLive": True})):
        with pytest.raises(Refused):
            c.check_query(q, opts)
    assert c.is_costly(None, '"mimikatz"', {})  # free text: scans every event in range
    assert not c.is_costly(None, "#event_simpleName=ProcessRollup2 ComputerName=dc01", {})


# ------------------------------------------------------------------ queries
def test_search_job_bounds_polls_and_cleans_up(parts, fake):
    eng, agent = make(parts, fake)
    out = eng.submit(agent, "cs", "#event_simpleName=ProcessRollup2", "encoded powershell",
                     "2026-12-31T00:00:00Z", "2026-12-31T06:00:00Z")
    assert out["status"] == "succeeded", out
    assert [r["ComputerName"] for r in out["rows"]] == ["dc01", "fs02"]
    assert fake.started == {"queryString": "#event_simpleName=ProcessRollup2", "start": 1798675200000,
                            "end": 1798696800000, "isLive": False}
    assert fake.deleted == ["job-1"]  # the finished job is released, not left on the tenant
    assert fake.tokens == 1


def test_failed_search_is_stopped_and_named(parts, fake):
    fake.fail_job = True
    eng, agent = make(parts, fake)
    out = eng.submit(agent, "cs", "ComputerName=dc01 | foo()", "bad function", "-1h")
    assert out["status"] == "failed" and "CrowdStrike returned HTTP 400" in out["error"]
    assert "Unknown function" in out["error"] and fake.deleted == ["job-1"]


def test_lookups_fetch_ids_then_entities(parts, fake):
    eng, agent = make(parts, fake)
    out = eng.submit(agent, "cs", "alerts", "high alerts", tool="lookup", options={"filter": "severity:>=70"})
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["composite_id"] == "cid:ind:a1" and out["rows"][0]["device.hostname"] == "dc01"
    out = eng.submit(agent, "cs", "hosts", "windows hosts", tool="lookup", options={"filter": "platform_name:'Windows'",
                                                                                     "limit": 2})
    assert [r["hostname"] for r in out["rows"]] == ["h-aid1", "h-aid2"]
    out = eng.submit(agent, "cs", "hosts", "bad", tool="lookup", options={"limit": 999999})
    assert out["status"] in ("failed", "refused")


def test_token_cached_and_renewed_after_401(parts, fake):
    eng, agent = make(parts, fake)
    eng.submit(agent, "cs", "hosts", "a", tool="lookup")
    eng.submit(agent, "cs", "hosts", "b", tool="lookup")
    assert fake.tokens == 1
    fake.valid.clear()  # revoked on the server
    out = eng.submit(agent, "cs", "hosts", "c", tool="lookup")
    assert out["status"] == "succeeded", out
    assert fake.tokens == 2


def test_sign_in_checks_the_client_and_never_keeps_a_bad_one(fake):
    c = CrowdStrikeConnector()
    conn = {"name": "cs", "platform": "crowdstrike", "config": c.validate_config({"cloud": "eu-1"}), "caller": None}
    cred = c.sign_in(conn, "oauth_client", {"client_id": "cid", "client_secret": "sek"}, None)
    assert cred["type"] == "oauth_client" and cred["access_token"] == "tok1"
    with pytest.raises(AuthRequired):
        c.sign_in(conn, "oauth_client", {"client_id": "cid", "client_secret": "wrong"}, None)
    with pytest.raises(SwitchboardError):
        c.sign_in(conn, "oauth_client", {"client_id": "", "client_secret": "x"}, None)


def test_rate_limit_retry_after_epoch_header():
    r = httpx.Response(429, headers={"X-RateLimit-RetryAfter": str(int(time.time()) + 5)})
    assert 3.5 <= gateway._retry_after(r, 0) <= 5.5
