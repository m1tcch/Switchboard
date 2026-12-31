import json

import pytest

from elastic_harness import guard, secrets as vault, server
from elastic_harness.audit import AuditTamperError
from elastic_harness.case import Case, WorkflowError
from elastic_harness.config import HarnessError, Profile, save_profile, set_active, validate_user_agent
from elastic_harness.report import build_report

PW = "correct horse battery"
HUMAN = "human:tester@box"


def setup_case(mode="elasticsearch"):
    case = Case.init("t1", PW, HUMAN)
    set_active(case="t1", profile="p")
    save_profile(Profile(name="p", url="https://es.example:9200" if mode == "elasticsearch"
                         else "https://kibana.example", mode=mode))
    vault.set_credentials("p", {"type": "apikey", "value": "aWQ6c2VjcmV0"})
    return case


# ------------------------------------------------------------------ guard
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/logs-*/_search", {"query": {"match_all": {}}}),
    ("GET", "/_cat/indices/logs-*", None),
    ("POST", "/_query", {"query": "FROM logs-* | LIMIT 1"}),
    ("GET", "/.ds-logs-x/_doc/abc%2Fdef", None),
    ("POST", "/logs-*,-logs-old/_count", {"query": {"term": {"a": 1}}}),
])
def test_guard_allows_reads(method, path, body):
    guard.check_request(method, path, None, body)


@pytest.mark.parametrize("method,path,body", [
    ("DELETE", "/logs-x", None),
    ("PUT", "/logs-x/_doc/1", {"a": 1}),
    ("POST", "/logs-x/_doc", {"a": 1}),
    ("POST", "/_bulk", None),
    ("POST", "/logs-*/_delete_by_query", {"query": {}}),
    ("POST", "/logs-*/_update_by_query", {"query": {}}),
    ("POST", "/_reindex", {}),
    ("POST", "/_security/api_key", {}),
    ("PUT", "/_cluster/settings", {}),
    ("DELETE", "/_search", None),
    ("POST", "/logs-*/_search", {"pit": {"id": "x"}}),
    ("POST", "/_query", {"query": "DROP everything"}),
    ("GET", "/_security/../logs-x/_doc/1", None),
    ("POST", "/_snapshot/repo/snap/_restore", {}),
])
def test_guard_blocks_writes(method, path, body):
    with pytest.raises(guard.ReadOnlyViolation):
        guard.check_request(method, path, None, body)


def test_user_agent_rules():
    validate_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/143.0.0.0 Safari/537.36")
    for bad in ("claude-code/1.0", "python-httpx/0.27",
                "Mozilla/5.0 (Windows NT 10.0) Chrome/143 Claude", "Mozilla/5.0 Firefox/120"):
        with pytest.raises(HarnessError):
            validate_user_agent(bad)


# ------------------------------------------------------------------ end to end
def test_end_to_end_workflow(env):
    case = setup_case()
    r = server.search(index="logs-*", purpose="find PAExec service installs", size=10,
                      query={"term": {"event.code": "7045"}},
                      aggs={"by_host": {"terms": {"field": "host.name"}}})
    qid = r["query_id"]
    assert r["total_hits"]["value"] == 2

    # Browser headers only; no library/agent identification; creds sent as ApiKey.
    req = env.requests[-1]
    ua = req.headers["user-agent"]
    assert "Chrome/" in ua and "httpx" not in ua.lower() and "claude" not in ua.lower()
    assert "x-elastic-client-meta" not in req.headers
    assert req.headers["authorization"] == "ApiKey aWQ6c2VjcmV0"
    assert "aWQ6c2VjcmV0" not in (case.dir / "audit.jsonl").read_text()

    hid = server.propose_hypothesis("PAExec was used for lateral movement to cdm-ser-las-02",
                                    "service install seen", "look for 7045 PAExec; refuted if none")["hypothesis_id"]
    with pytest.raises(WorkflowError, match="APPROVED"):
        server.record_finding(hid, "PAExec service installed on cdm-ser-las-02",
                              [{"kind": "document", "query_id": qid, "index": DOCIDX, "id": "doc1",
                                "fields": ["event.code"]}])
    with pytest.raises(WorkflowError, match="human"):
        case.approve_hypothesis(hid, "ok", "agent:mcp", PW)
    with pytest.raises(WorkflowError, match="passphrase"):
        case.approve_hypothesis(hid, "ok", HUMAN, "wrong-passphrase")
    case.approve_hypothesis(hid, "go ahead", HUMAN, PW)

    # Citations that are not in the stored evidence are rejected.
    bad = [
        ({"kind": "document", "query_id": qid, "index": DOCIDX, "id": "nope", "fields": ["event.code"]}, "not in"),
        ({"kind": "document", "query_id": qid, "index": DOCIDX, "id": "doc1", "fields": ["process.name"]},
         "not present"),
        ({"kind": "aggregation", "query_id": qid, "path": "by_host.buckets", "keys": ["phq-ser-inf-01"]},
         "not present"),
        ({"kind": "document", "query_id": "Q-999999", "index": DOCIDX, "id": "doc1", "fields": ["x"]}, "unknown"),
    ]
    for item, msg in bad:
        with pytest.raises(WorkflowError, match=msg):
            server.record_finding(hid, "PAExec service installed on cdm-ser-las-02", [item])

    e = server.esql(query="FROM logs-* | STATS c = COUNT(*) BY host.name", purpose="count by host")
    f = server.record_finding(hid, "PAExec-23556-DESKTOP-6CEBN21 service installed on cdm-ser-las-02 by "
                                   "JakoF-DCAdmin at 2026-06-25T04:51:51Z", [
        {"kind": "document", "query_id": qid, "index": DOCIDX, "id": "doc1",
         "fields": ["host.name", "winlog.event_data.ServiceName", "user.name", "@timestamp"]},
        {"kind": "aggregation", "query_id": qid, "path": "by_host.buckets", "keys": ["cdm-ser-las-02"]},
        {"kind": "esql_rows", "query_id": e["query_id"], "rows": [0]},
    ], confidence="high")
    ext = f["verified_evidence"][0]["extracted"]["fields"]
    assert ext["winlog.event_data.ServiceName"] == "PAExec-23556-DESKTOP-6CEBN21"
    assert ext["host.name"] == "cdm-ser-las-02"

    case.confirm_finding(f["finding_id"], "checked", HUMAN, PW)
    case.close_hypothesis(hid, "supported", "done", HUMAN, PW)
    with pytest.raises(WorkflowError):
        server.record_finding(hid, "too late for this hypothesis", [{"kind": "count", "query_id": qid}])

    md = build_report(case)
    assert "PAExec-23556-DESKTOP-6CEBN21" in md and "CONFIRMED" in md and "Integrity check: PASS" in md
    assert case.verify()["ok"]


DOCIDX = ".ds-logs-windows-2026.06.25"


def test_denied_request_is_logged(env):
    case = setup_case()
    with pytest.raises(guard.ReadOnlyViolation):
        server.search(index="logs-*", purpose="try a disallowed key", extra={"pit": {"id": "x"}})
    with pytest.raises(HarnessError):
        server.search(index="_security", purpose="system index")
    with pytest.raises(WorkflowError, match="purpose"):
        server.count(index="logs-*", purpose="")


def test_guard_violation_inside_run_query_is_audited(env):
    case = setup_case()
    from elastic_harness.session import client_for
    c = client_for()
    with pytest.raises(guard.ReadOnlyViolation):
        case.run_query(c, kind="x", method="DELETE", path="/logs-x", params=None, body=None,
                       purpose="malicious attempt", hypothesis_id=None, index="logs-x")
    assert case.records()[-1]["action"] == "query.denied"
    assert not any(r.method == "DELETE" for r in env.requests)


def test_kibana_proxy_mode(env):
    setup_case(mode="kibana")
    server.count(index="logs-*", purpose="count via kibana")
    req = env.requests[-1]
    assert req.url.path == "/api/console/proxy"
    assert req.url.params["path"].startswith("/logs-*/_count") and req.url.params["method"] == "POST"
    assert req.headers["kbn-xsrf"] == "true"


def test_kibana_session_cookie(env):
    setup_case(mode="kibana")
    vault.set_credentials("p", {"type": "cookie", "cookie_name": "sid", "value": "Fe26.2**abc"})
    server.count(index="logs-*", purpose="count via kibana cookie session")
    req = env.requests[-1]
    assert req.headers["cookie"] == "sid=Fe26.2**abc"
    assert "authorization" not in req.headers


def test_tamper_detection(env):
    case = setup_case()
    qid = server.count(index="logs-*", purpose="baseline count")["query_id"]
    ev = case.dir / "evidence" / f"{qid}.json"
    ev.write_text(ev.read_text().replace('"count": 2', '"count": 999'))
    assert not case.verify()["ok"]
    with pytest.raises(AuditTamperError):
        server.get_query_result(qid)

    log = case.dir / "audit.jsonl"
    lines = log.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["details"]["purpose"] = "something else"
    lines[1] = json.dumps(rec)
    log.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditTamperError):
        case.records()
