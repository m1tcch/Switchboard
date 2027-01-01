"""Agent web API: the same tools as MCP over plain HTTPS/JSON, for orgs where MCP is blocked."""

import pytest
from starlette.testclient import TestClient

from fakes import mock_platform, register_stub
from switchboard.app_state import AppState
from switchboard.mcp_app import build


@pytest.fixture
def state(home, monkeypatch):
    register_stub(monkeypatch)
    transport, calls = mock_platform()
    st = AppState.open(home, master_key=b"m" * 32, transport=transport, wait_seconds=5)
    for cid in ("CASE1", "CASE2"):
        st.repo.create_case(cid, cid, "auto", "admin")
        c = st.repo.create_connection(cid, "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
        st.repo.put_credential(c["id"], "api_key", {"api_key": "T"}, "admin")
    return st


@pytest.fixture
def api(state):
    app, _ = build(state)
    return TestClient(app, base_url="http://127.0.0.1:8765")


def h(state, case="CASE1"):
    return {"Authorization": f"Bearer {state.repo.create_agent_key(case, 'curl', 'admin')}"}


def test_rest_requires_key(api):
    assert api.get("/api/v1").status_code == 401
    assert api.post("/api/v1/query", json={}).status_code == 401


def test_rest_listing_describes_tools(api, state):
    r = api.get("/api/v1", headers=h(state))
    tools = r.json()["tools"]
    assert r.status_code == 200 and {"status", "query", "get_query", "check_evidence"} <= set(tools) and "record_finding" not in tools
    assert "purpose" in tools["query"]["params"] and tools["query"]["params"]["purpose"]["required"] is True
    assert "instructions" in r.json()


def test_rest_query_runs_and_is_audited(api, state):
    r = api.post("/api/v1/query", headers=h(state), json={"connection": "c1", "query": "users", "purpose": "rest"})
    assert r.status_code == 200 and r.json()["status"] == "succeeded" and r.json()["rows"][0]["q"] == "users"
    calls = [x for x in state.auditor.for_case("CASE1").read_all() if x["action"] == "mcp.call"]
    assert calls[-1]["details"]["tool"] == "query" and calls[-1]["details"]["via"] == "rest"
    assert api.post("/api/v1/status", headers=h(state), json={}).json()["case"]["id"] == "CASE1"


def test_rest_refusal_is_reported_not_raised(api, state):
    r = api.post("/api/v1/query", headers=h(state), json={"connection": "c1", "query": "DROP x", "purpose": "p"})
    assert r.status_code == 200 and r.json()["status"] == "refused"


def test_rest_errors(api, state):
    hh = h(state)
    assert api.post("/api/v1/nope", headers=hh, json={}).status_code == 404
    assert api.post("/api/v1/query", headers=hh, json={"connection": "c1"}).status_code == 400  # missing args
    assert api.post("/api/v1/query", headers=hh, json={"agent": {"case_id": "CASE2"}, "connection": "c1",
                                                      "query": "x", "purpose": "p"}).status_code == 400
    assert api.post("/api/v1/query", headers=hh, content=b"not json",
                    ).status_code == 400
    assert api.post("/api/v1/get_query", headers=hh, json={"query_id": "Q-999999"}).status_code == 404


def test_rest_cross_case(api, state):
    q = api.post("/api/v1/query", headers=h(state), json={"connection": "c1", "query": "users", "purpose": "p"}).json()
    r = api.post("/api/v1/get_query", headers=h(state, "CASE2"), json={"query_id": q["query_id"]})
    assert r.status_code == 404


def test_rest_foreign_host_refused(state):
    app, _ = build(state)
    c = TestClient(app, base_url="http://evil.example.com")
    assert c.get("/api/v1", headers=h(state)).status_code == 400


@pytest.mark.parametrize("tool,body", [
    ("query", {"connection": "c1", "query": "x", "purpose": "p", "time_from": 5}),
    ("query", {"connection": "c1", "query": "x", "purpose": 7}),
    ("query", {"connection": "c1", "query": "x", "purpose": "p", "options": "x"}),
    ("submit_batch", {"purpose": "p", "queries": ["not-a-dict"]}),
    ("list_queries", {"limit": "abc"}),
])
def test_rest_wrong_types_are_400_and_leave_no_stuck_rows(api, state, tool, body):
    r = api.post(f"/api/v1/{tool}", headers=h(state), json=body)
    assert r.status_code == 400 and "error" in r.json()
    with state.db.tx() as c:
        stuck = c.execute("SELECT id FROM query WHERE status='checking'").fetchall()
    assert stuck == []


def test_rest_cross_case_access_audited_as_refusal(api, state):
    other = api.post("/api/v1/query", headers=h(state, "CASE2"),
                     json={"connection": "c1", "query": "x", "purpose": "p"}).json()
    r = api.post("/api/v1/get_query", headers=h(state), json={"query_id": other["query_id"]})
    assert r.status_code == 404
    recs = [x for x in state.auditor.for_case("CASE1").read_all() if x["action"] == "agent.refused"]
    assert recs and recs[-1]["details"]["tool"] == "get_query"


def _usage(state, case="CASE1"):
    return [dict(r) for r in state.db.conn.execute("SELECT tool, model, est_tokens, out_tokens FROM usage "
                                                   "WHERE case_id=? ORDER BY id", (case,))]


def test_reported_model_prices_every_call(api, state):
    hdr = h(state)
    r = api.post("/api/v1/status", json={"model": "claude-sonnet-5-6"}, headers=hdr)
    assert r.status_code == 200, r.text
    api.post("/api/v1/query", json={"connection": "c1", "query": "users", "purpose": "p"}, headers=hdr)
    rows = _usage(state)
    assert {u["model"] for u in rows} == {"claude-sonnet-5-6"}
    assert any(u["out_tokens"] > 0 for u in rows if u["tool"] == "query")  # the call itself: model output
    assert any(u["est_tokens"] > 0 for u in rows if u["tool"] in ("query", "get_query"))  # result: model input
    key = state.repo.list_agent_keys("CASE1")[-1]
    assert key["model"] == "claude-sonnet-5-6"
    api.post("/api/v1/list_groups", json={}, headers={**hdr, "X-Switchboard-Model": "claude-haiku-5-5"})
    assert _usage(state)[-1]["model"] == "claude-haiku-5-5"  # a header wins for that request
    assert api.post("/api/v1/status", json={"model": "bad model id!"}, headers=hdr).status_code == 400
