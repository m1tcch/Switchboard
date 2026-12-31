"""Agent listener tests.

Tool logic is tested through AgentTools directly; the MCP wiring (HTTP auth middleware, tool registration,
per-call key resolution) is tested end to end against a real uvicorn server on a free port.
"""

import asyncio
import json
import socket
import threading
import time

import httpx
import httpx2
import pytest
import uvicorn

from fakes import mock_platform, register_stub
from switchboard.app_state import AppState
from switchboard.mcp_app import AgentTools, build
from switchboard.util import NotFound, SwitchboardError


@pytest.fixture
def state(home, monkeypatch):
    register_stub(monkeypatch)
    transport, calls = mock_platform()
    st = AppState.open(home, master_key=b"m" * 32, transport=transport, wait_seconds=5)
    for cid in ("CASE1", "CASE2"):
        st.repo.create_case(cid, cid, "auto", "admin")
        c = st.repo.create_connection(cid, "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
        st.repo.put_credential(c["id"], "api_key", {"api_key": "T"}, "admin")
    st.calls = calls
    return st


def agent(st, case):
    return st.repo.resolve_agent_key(st.repo.create_agent_key(case, f"claude-{case}", "admin"))


def test_status_shows_only_own_case(state):
    t = AgentTools(state)
    s = t.status(agent(state, "CASE1"))
    assert s["case"]["id"] == "CASE1" and [c["name"] for c in s["connections"]] == ["c1"]
    assert s["connections"][0]["lookups"] == {"list_items": "List items"}


def test_cross_case_query_id_not_found(state):
    t = AgentTools(state)
    a1, a2 = agent(state, "CASE1"), agent(state, "CASE2")
    q = t.query(a1, "c1", "users", "p")            # Q-000001 exists only in CASE1
    g = t.create_group(a1, "phase", "Initial access")  # G-0001 exists only in CASE1
    with pytest.raises(NotFound):
        t.get_query(a2, q["query_id"])
    with pytest.raises(NotFound):
        t.move_query(a2, q["query_id"], None)
    out = t.query(a2, "c1", "users", "p", group_id=g["id"])
    assert out["status"] == "refused" and out["check"] == "group"
    refusals = [r for r in state.auditor.for_case("CASE2").read_all() if r["action"] == "query.refused"]
    assert refusals[-1]["details"]["check"] == "group"
    assert "users" not in json.dumps(t.list_groups(a2))


def test_case2_cannot_read_case1_rows(state):
    t = AgentTools(state)
    a1, a2 = agent(state, "CASE1"), agent(state, "CASE2")
    for i in range(3):
        t.query(a1, "c1", f"q{i}", "p")
    with pytest.raises(NotFound):
        t.get_query(a2, "Q-000003")  # exists only in CASE1
    assert t.list_queries(a2)["queries"] == []


def test_record_finding_verifies_citations(state):
    t = AgentTools(state)
    a = agent(state, "CASE1")
    q = t.query(a, "c1", "users", "p")
    g = t.create_group(a, "hypothesis", "H1")
    with pytest.raises(SwitchboardError):
        t.record_finding(a, g["id"], "wrong", [{"query_id": q["query_id"], "row": 0, "fields": {"q": "nope"}}])
    ok = t.record_finding(a, g["id"], "right", [{"query_id": q["query_id"], "row": 0, "fields": {"q": "users"}}])
    assert ok["finding_id"] == "F-0001"


def test_usage_recorded_for_non_query_tools(state):
    t = AgentTools(state)
    a = agent(state, "CASE1")
    t.status(a)
    n = state.db.conn.execute("SELECT SUM(est_tokens) FROM usage WHERE tool='status'").fetchone()[0]
    assert n > 0


# ------------------------------------------------------------------ end to end over HTTP
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def server(state):
    app, _ = build(state)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp"
    srv.should_exit = True
    th.join(5)


class Bearer(httpx2.Auth):
    def __init__(self, key):
        self.key = key

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.key}"
        yield request


def test_no_key_401(server):
    r = httpx.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code == 401


def test_revoked_key_401(server, state):
    key = state.repo.create_agent_key("CASE1", "old", "admin")
    state.repo.revoke_agent_key(state.repo.resolve_agent_key(key)["id"], "admin")
    r = httpx.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 401


def test_admin_cookie_not_accepted(server):
    r = httpx.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, cookies={"sb_admin": "anything"})
    assert r.status_code == 401


def test_query_tool_end_to_end_auto(server, state):
    from mcp import Client
    key = state.repo.create_agent_key("CASE1", "claude", "admin")

    async def run():
        async with Client(server, auth=Bearer(key)) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            res = await c.call_tool("query", {"connection": "c1", "query": "users", "purpose": "e2e"})
            st = await c.call_tool("status", {})
            return names, res, st

    names, res, st = asyncio.run(run())
    assert {"status", "query", "get_query", "record_finding", "create_group", "submit_batch"} <= names
    data = res.structured_content if res.structured_content is not None else json.loads(res.content[0].text)
    assert data["status"] == "succeeded" and data["rows"][0]["q"] == "users"
    sdata = st.structured_content or json.loads(st.content[0].text)
    assert sdata["case"]["id"] == "CASE1"


def test_foreign_host_header_refused_on_agent_port(server, state):
    key = state.repo.create_agent_key("CASE1", "claude", "admin")
    r = httpx.post(server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   headers={"Authorization": f"Bearer {key}", "Host": "evil.example.com"})
    assert r.status_code in (400, 421)


def test_mcp_cross_case_get_query_audited_as_refusal(server, state):
    from mcp import Client
    other = AgentTools(state).query(agent(state, "CASE2"), "c1", "users", "p")
    key = state.repo.create_agent_key("CASE1", "claude", "admin")

    async def run():
        async with Client(server, auth=Bearer(key)) as c:
            try:
                return await c.call_tool("get_query", {"query_id": other["query_id"]})
            except Exception as e:  # some client versions raise on tool errors
                return e

    res = asyncio.run(run())
    assert isinstance(res, Exception) or res.is_error
    recs = [r for r in state.auditor.for_case("CASE1").read_all() if r["action"] == "agent.refused"]
    assert recs and recs[-1]["details"] == {"tool": "get_query", "via": "mcp", "reason": recs[-1]["details"]["reason"]}
