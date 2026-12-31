import json
import threading
import time

import httpx
import pytest

from fakes import mock_platform, register_stub
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.policy import Policy


def make(parts, monkeypatch, mode="auto", handler=None, wait=5.0, case="CASE1"):
    register_stub(monkeypatch)
    repo = parts.repo
    repo.create_case(case, "t", mode, "admin")
    conn = repo.create_connection(case, "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    repo.put_credential(conn["id"], "api_key", {"api_key": "T"}, "admin")
    transport, calls = mock_platform(handler)
    eng = Engine(repo, Gateway(repo, transport), parts.evidence, Policy(), wait_seconds=wait)
    key = repo.create_agent_key(case, "claude", "admin")
    agent = repo.resolve_agent_key(key)
    return eng, agent, calls


def actions(parts, case="CASE1"):
    return [r["action"] for r in parts.auditor.for_case(case).read_all()]


def test_auto_runs_and_stores_evidence(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "users", "who logged in")
    assert out["status"] == "succeeded" and out["untrusted_data"] is True
    assert out["rows"] == [{"q": "users", "n": 1}] and out["row_count"] == 1
    doc = parts.evidence.load("CASE1", out["evidence_sha256"])
    assert doc["rows"] == out["rows"] and doc["query_id"] == out["query_id"]
    assert out["est_tokens"] > 0


def test_purpose_required(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "users", "  ")
    assert out["status"] == "refused" and out["check"] == "purpose" and calls == []


def test_unknown_connection_refused(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "nope", "users", "p")
    assert out["status"] == "refused" and out["check"] == "connection"


def test_manual_waits_then_approve_runs(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="manual")
    out = eng.submit(agent, "c1", "users", "p")
    assert out["status"] == "pending_approval" and calls == []
    eng.approve("CASE1", [out["query_id"]], "admin")
    eng.wait("CASE1", out["query_id"], 5)
    got = eng.get(agent, out["query_id"])
    assert got["status"] == "succeeded" and len(calls) == 1


def test_reject_never_sends(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="manual")
    out = eng.submit(agent, "c1", "users", "p")
    eng.reject("CASE1", [out["query_id"]], "admin", "too broad")
    assert eng.get(agent, out["query_id"])["status"] == "cancelled" and calls == []
    with pytest.raises(Exception):
        eng.approve("CASE1", [out["query_id"]], "admin")


def test_batch_approve_all(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="batch")
    b = eng.submit_batch(agent, "triage", [{"connection": "c1", "query": "a"}, {"connection": "c1", "query": "b"},
                                           {"connection": "c1", "query": "DROP x"}])
    assert [i["status"] for i in b["items"]] == ["pending_approval", "pending_approval", "refused"]
    eng.decide_batch("CASE1", b["batch_id"], True, "admin")
    for i in b["items"][:2]:
        eng.wait("CASE1", i["query_id"], 5)
        assert eng.get(agent, i["query_id"])["status"] == "succeeded"
    assert len(calls) == 2


def test_batch_mode_single_query_is_batch_of_one(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="batch")
    out = eng.submit(agent, "c1", "users", "p")
    assert out["status"] == "pending_approval" and out["batch_id"].startswith("B-")


def test_connection_override_mode(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="auto")
    parts.repo.update_connection("CASE1", "c1", "admin", approval_mode="manual")
    assert eng.submit(agent, "c1", "users", "p")["status"] == "pending_approval"


def test_costly_needs_approval_in_auto(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "costly scan", "p")
    assert out["status"] == "pending_approval" and "costly" in out["message"] and calls == []


def test_guard_refusal_recorded_and_not_sent(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "DROP table", "p")
    assert out["status"] == "refused" and out["check"] == "guard" and calls == []
    row = parts.db.conn.execute("SELECT status, refusal_check FROM query WHERE id=?", (out["query_id"],)).fetchone()
    assert tuple(row) == ("refused", "guard")
    assert "query.refused" in actions(parts)


def test_bad_time_refused(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "users", "p", time_from="2026-01-01T00:00:00")
    assert out["status"] == "refused" and out["check"] == "time_range"


def test_search_without_time_gets_default(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "users", "p")
    sent = json.loads(calls[0].content)
    assert sent["from"] and sent["to"] and out["time_range"] == [sent["from"], sent["to"]]


def test_lookup_has_no_time_bound(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "list_items", "p", tool="lookup", options={})
    assert out["status"] == "succeeded" and out["time_range"] is None


def test_audit_requested_before_http(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    eng.submit(agent, "c1", "users", "p")
    a = actions(parts)
    assert a.index("query.requested") < a.index("http.request") < a.index("query.completed")


def test_concurrency_limit(parts, monkeypatch):
    state = {"now": 0, "max": 0}
    lock = threading.Lock()

    def slow(req):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.3)
        with lock:
            state["now"] -= 1
        return httpx.Response(200, json={"rows": []})

    eng, agent, calls = make(parts, monkeypatch, handler=slow, wait=0.01)
    ids = [eng.submit(agent, "c1", f"q{i}", "p")["query_id"] for i in range(3)]
    for qid in ids:
        eng.wait("CASE1", qid, 5)
    assert state["max"] == 2 and all(eng.get(agent, q)["status"] == "succeeded" for q in ids)


def test_running_returned_when_slow(parts, monkeypatch):
    def slow(req):
        time.sleep(0.3)
        return httpx.Response(200, json={"rows": []})
    eng, agent, calls = make(parts, monkeypatch, handler=slow, wait=0.01)
    out = eng.submit(agent, "c1", "q", "p")
    assert out["status"] in ("running", "queued") and "get_query" in out["message"]
    eng.wait("CASE1", out["query_id"], 5)


def test_needs_reauth_fails_query(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, handler=lambda r: httpx.Response(401, json={}))
    out = eng.submit(agent, "c1", "q", "p")
    assert out["status"] == "failed" and "sign in again" in out["error"]
    assert parts.repo.get_connection("CASE1", "c1")["status"] == "needs_reauth"
    again = eng.submit(agent, "c1", "q", "p")
    assert again["status"] == "refused" and again["check"] == "connection"


def test_platform_error_fails_query(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, handler=lambda r: httpx.Response(500, text="boom"))
    out = eng.submit(agent, "c1", "q", "p")
    assert out["status"] == "failed" and out["error"]


def test_restart_recovery(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="manual")
    pending = eng.submit(agent, "c1", "q", "p")["query_id"]
    with parts.db.tx() as c:
        c.execute("INSERT INTO query(id, case_id, status, created_at) VALUES('Q-000900','CASE1','running','x')")
        c.execute("INSERT INTO query(id, case_id, status, created_at) VALUES('Q-000901','CASE1','queued','x')")
    eng2 = Engine(parts.repo, eng.gateway, parts.evidence, Policy())
    eng2.recover_on_start()
    st = dict(parts.db.conn.execute("SELECT id, status FROM query").fetchall())
    assert st[pending] == "pending_approval" and st["Q-000900"] == "failed" and st["Q-000901"] == "failed"
    err = parts.db.conn.execute("SELECT error FROM query WHERE id='Q-000900'").fetchone()[0]
    assert "interrupted by restart" in err


def test_large_result_10000_rows(parts, monkeypatch):
    big = {"rows": [{"i": i, "user": f"u{i}"} for i in range(10000)]}
    eng, agent, calls = make(parts, monkeypatch, handler=lambda r: httpx.Response(200, json=big))
    out = eng.submit(agent, "c1", "q", "p")
    assert out["row_count"] == 10000 and len(out["rows"]) == 10000
    assert parts.evidence.load("CASE1", out["evidence_sha256"])["rows"][9999]["i"] == 9999
    page = eng.get(agent, out["query_id"], offset=9990, limit=20)
    assert [r["i"] for r in page["rows"]] == list(range(9990, 10000))


def test_est_tokens_recorded(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "q", "p")
    eng.get(agent, out["query_id"])
    n = parts.db.conn.execute("SELECT est_tokens FROM query WHERE id=?", (out["query_id"],)).fetchone()[0]
    assert n >= 2 * out["est_tokens"] - 5


def test_other_case_query_not_found(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "q", "p")
    parts.repo.create_case("CASE2", "t", "auto", "admin")
    other = parts.repo.resolve_agent_key(parts.repo.create_agent_key("CASE2", "x", "admin"))
    from switchboard.util import NotFound
    with pytest.raises(NotFound):
        eng.get(other, out["query_id"])


def test_huge_relative_time_refused_not_stuck(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    out = eng.submit(agent, "c1", "users", "p", time_from="-999999999d")
    assert out["status"] == "refused" and out["check"] == "time_range" and calls == []


def test_unexpected_check_error_marks_query_failed(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch)
    from switchboard import connectors

    def boom(query, options):
        raise TypeError("index must be a string")
    monkeypatch.setattr(connectors.get("stub"), "check_query", boom)
    out = eng.submit(agent, "c1", "users", "p")
    assert out["status"] == "failed" and calls == []
    q = eng.get(agent, out["query_id"])
    assert q["status"] == "failed" and "index must be a string" in q["error"]
    assert "query.failed" in actions(parts)


def test_closed_case_pending_query_cannot_be_approved(parts, monkeypatch):
    eng, agent, calls = make(parts, monkeypatch, mode="manual")
    out = eng.submit(agent, "c1", "users", "p")
    parts.repo.close_case("CASE1", "admin")
    from switchboard.util import SwitchboardError
    with pytest.raises(SwitchboardError):
        eng.approve("CASE1", [out["query_id"]], "admin")
    assert calls == []
