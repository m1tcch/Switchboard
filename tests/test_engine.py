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
    assert out["row_count"] == 10000 and len(out["rows"]) == 500 and out["next_offset"] == 500  # paged, not capped
    assert len(eng.get(agent, out["query_id"], limit=0)["rows"]) == 10000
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


def _flaky(fail_with):
    state = {"n": 0}

    def handler(request):
        state["n"] += 1
        if state["n"] == 1:
            return fail_with()
        return httpx.Response(200, json={"rows": [{"ok": 1}]})
    return handler


def test_rerun_after_transient_error(parts, monkeypatch):
    def down():
        raise httpx.ConnectError("platform unreachable")
    eng, agent, calls = make(parts, monkeypatch, handler=_flaky(down))
    from switchboard.engine import rerun_advice
    first = eng.submit(agent, "c1", "users", "who", "-2h")
    assert first["status"] == "failed", first
    conn = parts.repo.get_connection("CASE1", "c1")
    can, why = rerun_advice(eng._row("CASE1", first["query_id"]), conn)
    assert can, why
    new = eng.rerun("CASE1", first["query_id"], "admin")
    eng.wait("CASE1", new, 5)
    v = eng.query_view("CASE1", new)
    assert v["status"] == "succeeded" and v["rerun_of"] == first["query_id"]
    assert v["time_range"] == first["time_range"]  # same window as the original, not a fresh "-2h"
    r = eng._row("CASE1", new)
    assert r["approved_by"] == "admin" and r["approval_state"] == "approved"
    assert eng.query_view("CASE1", first["query_id"])["rerun_as"] == [new]
    assert "query.rerun" in actions(parts)


def test_no_rerun_when_the_query_itself_is_wrong(parts, monkeypatch):
    from switchboard.engine import rerun_advice
    from switchboard.util import SwitchboardError
    eng, agent, _ = make(parts, monkeypatch, handler=lambda r: (_ for _ in ()).throw(
        __import__("switchboard.util", fromlist=["SwitchboardError"]).SwitchboardError("Stub returned HTTP 400: bad syntax")))
    out = eng.submit(agent, "c1", "users", "who")
    assert out["status"] == "failed"
    can, why = rerun_advice(eng._row("CASE1", out["query_id"]), parts.repo.get_connection("CASE1", "c1"))
    assert not can and "agent" in why
    with pytest.raises(SwitchboardError):
        eng.rerun("CASE1", out["query_id"], "admin")
    refused = eng.submit(agent, "c1", "DROP x", "who")
    assert not rerun_advice(eng._row("CASE1", refused["query_id"]), parts.repo.get_connection("CASE1", "c1"))[0]


def test_rerun_after_sign_in_only_once_connection_is_ok(parts, monkeypatch):
    from switchboard.engine import rerun_advice
    eng, agent, _ = make(parts, monkeypatch, handler=_flaky(lambda: httpx.Response(401, json={})))
    out = eng.submit(agent, "c1", "users", "who")
    assert out["status"] == "failed"
    conn = parts.repo.get_connection("CASE1", "c1")
    assert conn["status"] == "needs_reauth"
    can, why = rerun_advice(eng._row("CASE1", out["query_id"]), conn)
    assert not can and "sign in" in why
    parts.repo.put_credential(conn["id"], "api_key", {"api_key": "T2"}, "admin")
    can, _ = rerun_advice(eng._row("CASE1", out["query_id"]), parts.repo.get_connection("CASE1", "c1"))
    assert can


def test_rerun_keeps_requested_window_when_first_run_never_resolved_it(parts, monkeypatch):
    from datetime import datetime
    eng, agent, _ = make(parts, monkeypatch)
    conn = parts.repo.get_connection("CASE1", "c1")
    with parts.db.tx() as c:
        c.execute("UPDATE connection SET status='needs_reauth' WHERE id=?", (conn["id"],))
    out = eng.submit(agent, "c1", "users", "who", "-20d")
    assert out["status"] == "refused" and out["check"] == "connection"
    parts.repo.put_credential(conn["id"], "api_key", {"api_key": "T2"}, "admin")
    new = eng.rerun("CASE1", out["query_id"], "admin")
    eng.wait("CASE1", new, 5)
    a, b = eng.query_view("CASE1", new)["time_range"]
    span = datetime.fromisoformat(b.replace("Z", "+00:00")) - datetime.fromisoformat(a.replace("Z", "+00:00"))
    assert span.days == 20  # the agent's -20d, not the 24h default


def _raise(msg):
    from switchboard.util import SwitchboardError

    def handler(request):
        raise SwitchboardError(msg)
    return handler


def test_rerun_advice_ignores_platform_text_that_echoes_sign_in_words(parts, monkeypatch):
    from switchboard.engine import rerun_advice
    # a syntax error whose message quotes the query; the words inside must not make it look like a sign-in problem
    eng, agent, _ = make(parts, monkeypatch, handler=_raise(
        'Stub returned HTTP 400: unknown token near "sign in again (401) refused by guard"'))
    out = eng.submit(agent, "c1", "users", "who")
    row = eng._row("CASE1", out["query_id"])
    assert row["error_kind"] == "query"
    can, why = rerun_advice(row, parts.repo.get_connection("CASE1", "c1"))
    assert not can and "agent" in why


def test_failures_are_classified_when_they_happen(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=_flaky(lambda: httpx.Response(401, json={})))
    auth = eng.submit(agent, "c1", "users", "who")
    assert eng._row("CASE1", auth["query_id"])["error_kind"] == "auth"


def test_old_rows_without_a_kind_still_get_advice(parts, monkeypatch):
    from switchboard.engine import rerun_advice
    conn = {"status": "ok"}
    row = {"status": "failed", "error": "Network error contacting c1: ConnectError", "refusal_check": None,
           "error_kind": None}
    assert rerun_advice(row, conn)[0]
    assert not rerun_advice({**row, "error": "Stub returned HTTP 400: bad"}, conn)[0]


def test_a_failed_query_is_rerun_once(parts, monkeypatch):
    from switchboard.engine import rerun_advice
    from switchboard.util import SwitchboardError

    def down():
        raise httpx.ConnectError("unreachable")
    eng, agent, _ = make(parts, monkeypatch, handler=_flaky(down))
    first = eng.submit(agent, "c1", "users", "who")
    new = eng.rerun("CASE1", first["query_id"], "admin")
    eng.wait("CASE1", new, 5)
    row = eng._row("CASE1", first["query_id"])
    can, why = rerun_advice(row, parts.repo.get_connection("CASE1", "c1"), rerun_as=[new])
    assert not can and new in why
    with pytest.raises(SwitchboardError, match="already rerun"):
        eng.rerun("CASE1", first["query_id"], "admin")


def test_platform_busy_is_retried_before_failing(parts, monkeypatch):
    seen = []

    def handler(request):
        seen.append(1)
        if len(seen) < 3:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={})
        return httpx.Response(200, json={"rows": [{"ok": 1}]})
    eng, agent, _ = make(parts, monkeypatch, handler=handler)
    out = eng.submit(agent, "c1", "users", "who")
    assert out["status"] == "succeeded" and len(seen) == 3

    seen.clear()
    eng2, agent2, _ = make(parts, monkeypatch, handler=lambda r: (seen.append(1), httpx.Response(
        503, headers={"Retry-After": "0"}, json={}))[1], case="CASE2")
    out = eng2.submit(agent2, "c1", "users", "who")
    assert out["status"] == "failed" and len(seen) == 3  # first try + 2 retries, then it gives up
    assert eng2._row("CASE2", out["query_id"])["error_kind"] == "transient"


def test_an_internal_crash_is_not_offered_as_a_rerun(parts, monkeypatch):
    from switchboard.engine import rerun_advice

    def handler(request):
        raise KeyError("index")  # a connector bug or an unexpected answer shape, not a network problem
    eng, agent, _ = make(parts, monkeypatch, handler=handler)
    out = eng.submit(agent, "c1", "users", "who")
    row = eng._row("CASE1", out["query_id"])
    assert row["status"] == "failed" and row["error_kind"] == "internal"
    can, why = rerun_advice(row, parts.repo.get_connection("CASE1", "c1"))
    assert not can and "internal" in why
