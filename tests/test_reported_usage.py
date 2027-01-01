"""Reported token usage: the agent's own counts, or Claude Code's OpenTelemetry metrics, over the estimate."""
import pytest
from starlette.testclient import TestClient

from test_rest import state  # noqa: F401  (fixture)
from switchboard import metrics
from switchboard.mcp_app import AgentTools, build


@pytest.fixture
def api(state):
    app, _ = build(state)
    return TestClient(app, base_url="http://127.0.0.1:8765")


def key(state, case="CASE1"):
    k = state.repo.create_agent_key(case, "claude", "admin")
    return k, state.repo.resolve_agent_key(k)


def otlp(points, metric="claude_code.token.usage", temporality=1, session="s-1"):
    return {"resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]},
        "scopeMetrics": [{"metrics": [{"name": metric, "unit": "tokens", "sum": {
            "aggregationTemporality": temporality, "isMonotonic": True,
            "dataPoints": [{"asDouble": v, "startTimeUnixNano": "1798700000000000000",
                            "timeUnixNano": "1798704000000000000",
                            "attributes": [{"key": "type", "value": {"stringValue": t}},
                                           {"key": "model", "value": {"stringValue": "claude-opus-5-6"}},
                                           {"key": "session.id", "value": {"stringValue": session}}]}
                           for t, v in points]}}]}]}]}


def test_agent_reports_its_own_counts(state):
    _, agent = key(state)
    out = AgentTools(state).report_usage(agent, input_tokens=1_000_000, output_tokens=100_000,
                                         model="claude-opus-5-6")
    assert out["recorded"] is True
    rep = metrics.summary(state.db, "CASE1")["reported"]
    assert rep["has_data"] and rep["input_tokens"] == 1_000_000 and rep["output_tokens"] == 100_000
    assert rep["cost_usd"] == pytest.approx(4.0 + 2.0)  # Opus 5.6: $4 / $20 per million


def test_bad_counts_are_refused(state):
    from switchboard.util import SwitchboardError
    _, agent = key(state)
    for bad in ({"input_tokens": -1, "output_tokens": 0}, {"input_tokens": "lots", "output_tokens": 0},
                {"input_tokens": 0, "output_tokens": 0, "cost_usd": -3}):
        with pytest.raises(SwitchboardError):
            AgentTools(state).report_usage(agent, **bad)


def test_claude_code_telemetry_delta(api, state):
    k, _ = key(state)
    hdr = {"Authorization": f"Bearer {k}"}
    r = api.post("/v1/metrics", json=otlp([("input", 2000), ("output", 500), ("cacheRead", 10000),
                                           ("cacheCreation", 1000)]), headers=hdr)
    assert r.status_code == 200
    api.post("/v1/metrics", json=otlp([("input", 1000)]), headers=hdr)
    api.post("/v1/metrics", json=otlp([("cost", 0.37)], metric="claude_code.cost.usage"), headers=hdr)
    rep = metrics.summary(state.db, "CASE1")["reported"]
    assert (rep["input_tokens"], rep["output_tokens"], rep["cache_read_tokens"], rep["cache_write_tokens"]) == \
        (3000, 500, 10000, 1000)
    assert rep["cost_usd"] == pytest.approx(0.37)  # Claude Code's own cost figure wins over the price table
    assert rep["per_agent"][0]["label"] == "claude"


def test_claude_code_telemetry_cumulative(api, state):
    k, _ = key(state)
    hdr = {"Authorization": f"Bearer {k}"}
    for v in (100, 250):
        api.post("/v1/metrics", json=otlp([("input", v)], temporality=2), headers=hdr)
    assert metrics.summary(state.db, "CASE1")["reported"]["input_tokens"] == 250
    api.post("/v1/metrics", json=otlp([("input", 40)], temporality=2, session="s-2"), headers=hdr)  # new session
    assert metrics.summary(state.db, "CASE1")["reported"]["input_tokens"] == 290


def test_telemetry_needs_a_key_and_json(api, state):
    assert api.post("/v1/metrics", json=otlp([("input", 1)])).status_code == 401
    k, _ = key(state)
    r = api.post("/v1/metrics", content=b"\x0a\x00", headers={"Authorization": f"Bearer {k}",
                                                               "Content-Type": "application/x-protobuf"})
    assert r.status_code == 415 and "http/json" in r.text
    assert api.post("/v1/metrics", json={"resourceMetrics": "x"},
                    headers={"Authorization": f"Bearer {k}"}).status_code == 400


def test_other_cases_and_no_reports_stay_apart(state):
    _, a1 = key(state, "CASE1")
    AgentTools(state).report_usage(a1, input_tokens=10, output_tokens=1, model="claude-opus-5-6")
    assert metrics.summary(state.db, "CASE2")["reported"]["has_data"] is False


def test_dashboard_shows_reported_spend(home, monkeypatch):
    import re
    from test_web_views import PW
    from switchboard.app_state import AppState
    from switchboard.web import auth as webauth
    from switchboard.web.app import build as build_admin
    st = AppState.open(home, master_key=b"m" * 32, wait_seconds=5)
    webauth.set_admin_password(st, PW)
    st.repo.create_case("C1", "t", "auto", "admin")
    agent = st.repo.resolve_agent_key(st.repo.create_agent_key("C1", "claude", "admin"))
    c = TestClient(build_admin(st), base_url="http://127.0.0.1:8766", follow_redirects=False)
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"password": PW, "csrf": tok})
    assert "reported by agents" not in c.get("/").text
    AgentTools(st).report_usage(agent, input_tokens=1_000_000, output_tokens=0, model="claude-opus-5-6")
    page = c.get("/").text
    assert "reported by agents" in page and "$4.00" in page


def test_current_claude_models_use_their_cache_read_price():
    p = metrics.DEFAULT_PRICES
    for m in ("claude-opus-5-6", "claude-opus-5-5", "claude-fable-5-2", "claude-mythos-5-2"):
        assert p[m]["cache_read_per_mtok"] == 0.20, m
    for m in ("claude-sonnet-5-6", "claude-sonnet-5-5"):
        assert p[m]["cache_read_per_mtok"] == 0.10, m
