import pytest
import re

from fakes import register_stub
from switchboard import metrics
from switchboard.web import charts


def seed(repo, db):
    repo.create_case("C1", "t", "auto", "admin")
    a = repo.create_connection("C1", "a", "stub", {"url": "https://api.test"}, "api_key", "admin")
    b = repo.create_connection("C1", "b", "stub", {"url": "https://api.test"}, "api_key", "admin")
    with db.tx() as c:
        c.execute("UPDATE connection SET platform='other' WHERE id=?", (b["id"],))
    rows = [("Q-000001", a, "succeeded", 10, 100, None, None), ("Q-000002", a, "succeeded", 5, 50, None, None),
            ("Q-000003", b, "succeeded", 1, 10, None, None), ("Q-000004", a, "failed", None, None, None, "HTTP 500"),
            ("Q-000005", b, "refused", None, None, "time_range", "range over 30 days")]
    with db.tx() as c:
        for qid, conn, st, n, by, chk, err in rows:
            c.execute("INSERT INTO query(id, case_id, connection_id, status, row_count, bytes, refusal_check, error, "
                      "created_at) VALUES(?,?,?,?,?,?,?,?, '2026-12-31T10:15:00Z')", (qid, "C1", conn["id"], st, n, by, chk, err))


def test_summary_counts(parts, monkeypatch):
    register_stub(monkeypatch)
    seed(parts.repo, parts.db)
    s = metrics.summary(parts.db, case_id="C1")
    assert s["by_status"] == {"succeeded": 3, "failed": 1, "refused": 1}
    plat = {p["platform"]: p for p in s["by_platform"]}
    assert plat["stub"]["queries"] == 3 and plat["stub"]["rows"] == 15 and plat["stub"]["bytes"] == 150
    assert plat["other"]["queries"] == 2 and plat["other"]["failed"] == 0 and plat["other"]["refused"] == 1
    assert s["over_time"] == [{"bucket": "2026-12-31T10", "succeeded": 3, "failed": 1, "refused": 1}]
    assert s["top_refusals"][0] == {"reason": "time_range: range over 30 days", "count": 1}
    assert s["top_errors"][0] == {"reason": "HTTP 500", "count": 1}
    assert metrics.summary(parts.db, case_id="C1", connection="b")["by_status"] == {"succeeded": 1, "refused": 1}
    assert metrics.summary(parts.db, case_id="C1", since="2027-01-01T00:00:00Z")["by_status"] == {}


def test_tokens_cost_from_price_table(parts, monkeypatch):
    register_stub(monkeypatch)
    parts.repo.create_case("C1", "t", "auto", "admin")
    key = parts.repo.create_agent_key("C1", "claude", "admin")
    kid = parts.repo.resolve_agent_key(key)["id"]
    metrics.record_usage(parts.db, "C1", kid, "query", 1_500_000)
    metrics.record_usage(parts.db, "C1", kid, "status", 500_000)
    parts.repo.set_setting("model_prices", {"m-cheap": {"input_per_mtok": 2.0}, "m-big": {"input_per_mtok": 10.0}}, "admin")
    t = metrics.summary(parts.db, case_id="C1")["tokens"]
    assert t["total"] == 2_000_000 and t["model"] == "m-cheap" and t["cost_usd"] == pytest.approx(4.0)
    assert t["per_agent"][0]["label"] == "claude" and t["per_agent"][0]["cost_usd"] == pytest.approx(4.0)
    assert t["by_tool"] == {"query": 1_500_000, "status": 500_000}
    parts.repo.set_setting("cost_model", "m-big", "admin")
    assert metrics.summary(parts.db, case_id="C1")["tokens"]["cost_usd"] == pytest.approx(20.0)


def test_svg_has_title_and_labels():
    svg = charts.bar([("sentinel", 12), ("elastic <x>", 3)], "Queries by platform")
    assert svg.startswith("<svg") and "<title>Queries by platform</title>" in svg
    assert "sentinel" in svg and ">12<" in svg and "elastic &lt;x&gt;" in svg and 'role="img"' in svg
    st = charts.stacked_time([{"bucket": "2026-12-31T10", "succeeded": 3, "failed": 1}], ["succeeded", "failed"])
    assert "<title>2026-12-31T10 succeeded: 3</title>" in st and "failed" in st
    assert charts.bar([], "Empty").count("No data") == 1


def test_long_bar_labels_shortened_with_full_title():
    svg = charts.bar([("smoke-agent (SMOKE-1-LONG-CASE)", 5)], "t")
    assert "smoke-agent (SMOKE-1-LON…" in svg and "<title>smoke-agent (SMOKE-1-LONG-CASE): 5</title>" in svg


def test_time_axis_labels_do_not_overlap():
    import re
    buckets = [{"bucket": f"2026-12-30T{h:02d}", "succeeded": 1} for h in range(12)]
    svg = charts.stacked_time(buckets, ["succeeded"])
    xs = [float(x) for x in re.findall(r'<text x="([\d.]+)" y="[\d.]+" [^>]*>[\d-]+ \d\dh</text>', svg)]
    assert len(xs) >= 2 and all(b - a >= 62 for a, b in zip(xs, xs[1:]))


def test_estimate_tokens_counts_words_numbers_and_json_punctuation():
    assert metrics.estimate_tokens("hello world") == 2
    assert metrics.estimate_tokens("EventCode 4624") == 4  # Event+Code, space-4+624... camelCase splits
    js = metrics.estimate_tokens({"user": "alice", "count": 3})
    assert 9 <= js <= 13  # chars/4 would say 8: JSON punctuation costs tokens
    sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert metrics.estimate_tokens(sha) > len(sha) / 4  # hex/base64 tokenise badly


def test_price_lookup_by_reported_model():
    prices = metrics.DEFAULT_PRICES
    assert metrics.price_for(prices, "claude-opus-5-5")[0] == "claude-opus-5-5"
    assert metrics.price_for(prices, "us.anthropic.claude-sonnet-5-6")[0] == "claude-sonnet-5-6"
    assert metrics.price_for(prices, "claude-opus-5-6[1m]")[0] == "claude-opus-5-6"
    assert metrics.price_for(prices, "claude-opus-7")[0] == "claude-opus"  # unknown version: family price
    assert metrics.price_for(prices, "gpt-something") is None
    assert metrics.price_for(prices, "claude-opus-5-50")[0] == "claude-opus-5"  # 5-5 must not match 5-50
    assert metrics.price_for(prices, "claude-opus-4-8-20260601")[0] == "claude-opus-4-8"


def test_other_vendor_models_priced():
    p = metrics.DEFAULT_PRICES
    for model, key in (("gpt-6.2-sol", "gpt-6.2-sol"), ("openai/gpt-5.4-mini", "gpt-5.4-mini"),
                       ("glm-5.1", "glm-5.1"), ("deepseek-v4-pro", "deepseek-v4-pro"),
                       ("kimi-k3.1-pro", "kimi-k3.1-pro"), ("gemini-3.1-pro-preview", "gemini-3.1-pro-preview"),
                       ("x-ai/grok-4.7", "grok-4.7"), ("qwen3.8-max", "qwen3.8-max")):
        assert metrics.price_for(p, model)[0] == key, model
    assert p["deepseek-flash"]["cache_read_per_mtok"] < p["deepseek-flash"]["input_per_mtok"]


def test_restore_prices_keeps_own_rows():
    merged = metrics.with_builtin_prices({"my-model": {"input_per_mtok": 1.0}, "gpt-6.2-sol": {"input_per_mtok": 9.0}})
    assert merged["my-model"]["input_per_mtok"] == 1.0 and merged["gpt-6.2-sol"]["input_per_mtok"] == 9.0
    assert "claude-opus-5-6" in merged


def test_cost_uses_each_calls_model_and_both_directions(parts, monkeypatch):
    register_stub(monkeypatch)
    parts.repo.create_case("C1", "t", "auto", "admin")
    kid = parts.repo.resolve_agent_key(parts.repo.create_agent_key("C1", "claude", "admin"))["id"]
    metrics.record_usage(parts.db, "C1", kid, "query", 1_000_000, model="claude-opus-5-5")
    metrics.record_usage(parts.db, "C1", kid, "query", 0, model="claude-opus-5-5", out_tokens=100_000)
    metrics.record_usage(parts.db, "C1", kid, "query", 1_000_000, model="claude-haiku-5-5")
    metrics.record_usage(parts.db, "C1", kid, "query", 1_000_000)  # no model reported: default price
    t = metrics.summary(parts.db, case_id="C1")["tokens"]
    by = {m["model"]: m for m in t["by_model"]}
    assert by["claude-opus-5-5"]["cost_usd"] == pytest.approx(4.0 + 2.0)  # $4/M in, $20/M out
    assert by["claude-haiku-5-5"]["cost_usd"] == pytest.approx(0.10)
    assert t["model"] == "claude-opus-5-6" and by["claude-opus-5-6 (default)"]["cost_usd"] == pytest.approx(4.0)
    assert t["cost_usd"] == pytest.approx(10.10) and t["out_total"] == 100_000


def test_context_reread_estimate_resets_between_sessions(parts, monkeypatch):
    register_stub(monkeypatch)
    parts.repo.create_case("C1", "t", "auto", "admin")
    kid = parts.repo.resolve_agent_key(parts.repo.create_agent_key("C1", "claude", "admin"))["id"]
    m = "claude-opus-5-5"
    for ts, tin, tout in [("2026-12-30T10:00:00Z", 0, 100), ("2026-12-30T10:00:01Z", 100_000, 0),
                          ("2026-12-30T10:05:00Z", 0, 100),  # this turn re-reads ~100,200 tokens of context
                          ("2026-12-30T13:00:00Z", 0, 100)]:  # three hours later: new session, nothing to re-read
        metrics.record_usage(parts.db, "C1", kid, "query", tin, model=m, out_tokens=tout)
        with parts.db.tx() as c:
            c.execute("UPDATE usage SET ts=? WHERE id=(SELECT MAX(id) FROM usage)", (ts,))
    t = metrics.summary(parts.db, case_id="C1")["tokens"]
    assert t["reread_total"] == 100_100
    assert t["context_cost_usd"] == pytest.approx(100_100 * 0.2 / 1_000_000)  # Opus 5.5 cache reads: $0.20/M


def test_time_buckets_fill_gaps_and_go_daily_for_long_ranges(parts, monkeypatch):
    register_stub(monkeypatch)
    seed(parts.repo, parts.db)
    with parts.db.tx() as c:
        c.execute("UPDATE query SET created_at='2026-12-31T13:05:00Z' WHERE id='Q-000005'")
    s = metrics.summary(parts.db, case_id="C1")
    assert [b["bucket"] for b in s["over_time"]] == ["2026-12-31T10", "2026-12-31T11", "2026-12-31T12", "2026-12-31T13"]
    assert s["over_time"][1] == {"bucket": "2026-12-31T11"} and s["bucket"] == "hour"
    with parts.db.tx() as c:
        c.execute("UPDATE query SET created_at='2026-12-20T09:00:00Z' WHERE id='Q-000001'")
    s = metrics.summary(parts.db, case_id="C1")
    assert s["bucket"] == "day" and s["over_time"][0]["bucket"] == "2026-12-20" and len(s["over_time"]) == 12


def test_duration_percentiles_and_cost_parts(parts, monkeypatch):
    register_stub(monkeypatch)
    seed(parts.repo, parts.db)
    with parts.db.tx() as c:
        for qid, ms in (("Q-000001", 100), ("Q-000002", 300), ("Q-000003", 2000)):
            c.execute("UPDATE query SET duration_ms=? WHERE id=?", (ms, qid))
    s = metrics.summary(parts.db, case_id="C1")
    assert s["duration_ms"] == {"p50": 300, "p95": 2000, "count": 3}
    metrics.record_usage(parts.db, "C1", None, "query", 1_000_000, model="claude-opus-5-5", out_tokens=100_000)
    t = metrics.summary(parts.db, case_id="C1")["tokens"]
    m = t["by_model"][0]
    assert m["in_cost_usd"] == pytest.approx(4.0) and m["out_cost_usd"] == pytest.approx(2.0)
    assert t["cumulative"][-1]["total_usd"] == pytest.approx(t["cost_with_context_usd"])


def test_more_charts_render_accessibly():
    svg = charts.stacked_bar([("splunk", {"succeeded": 3, "failed": 1})], ["succeeded", "failed"], "Outcome by platform")
    assert "<title>splunk failed: 1</title>" in svg and "succeeded" in svg
    line = charts.line([("2026-12-31T10", 0.5), ("2026-12-31T11", 1.25)], "Cumulative cost", money=True)
    assert "$1.25" in line and "<title>" in line
    assert "No data" in charts.line([], "x")


def test_switchboard_board_data(parts, monkeypatch):
    register_stub(monkeypatch)
    seed(parts.repo, parts.db)
    repo, db = parts.repo, parts.db
    k = repo.resolve_agent_key(repo.create_agent_key("C1", "claude-laptop", "admin", model="claude-opus-5-6"))
    old = repo.resolve_agent_key(repo.create_agent_key("C1", "old", "admin"))
    repo.revoke_agent_key(old["id"], "admin")
    with db.tx() as c:
        c.execute("UPDATE connection SET status='ok' WHERE name='a'")
        c.execute("UPDATE connection SET status='needs_reauth', status_detail='cookie expired' WHERE name='b'")
        c.execute("INSERT INTO query(id, case_id, connection_id, status, created_at) VALUES('Q-000009','C1',"
                  "(SELECT id FROM connection WHERE name='a'),'running', '2026-12-31T10:16:00Z')")
    b = metrics.switchboard(db, "C1")
    assert [a["label"] for a in b["agents"]] == ["claude-laptop"] and b["agents"][0]["model"] == "claude-opus-5-6"
    lines = {l["name"]: l for l in b["lines"]}
    assert lines["a"]["live"] and lines["a"]["queries"] == 4 and lines["a"]["state"] == "ok"
    assert not lines["b"]["live"] and lines["b"]["state"] == "needs sign-in"


def test_switchboard_svg_draws_cords_lamps_and_labels():
    board = {"case": {"id": "IR-1", "title": "Acme <ransomware>"},
             "agents": [{"label": "claude", "model": "gpt-6.2-sol"}],
             "lines": [{"name": "splunk-prod", "platform": "splunk", "state": "ok", "live": True, "queries": 12,
                        "pending": 0, "url": "/cases/IR-1/connections/splunk-prod"},
                       {"name": "kibana", "platform": "elastic", "state": "needs sign-in", "live": False, "queries": 0,
                        "pending": 2, "url": "/cases/IR-1/connections/kibana"}]}
    svg = charts.switchboard(board)
    assert svg.startswith("<svg") and 'role="img"' in svg and "<title>" in svg
    assert "splunk-prod" in svg and "needs sign-in" in svg and "gpt-6.2-sol" in svg and "2 waiting" in svg
    assert svg.count('class="cord live"') == 1 and 'class="cord unplugged"' in svg
    assert "&lt;ransomware&gt;" in svg and "<ransomware>" not in svg
    assert 'href="/cases/IR-1/connections/splunk-prod"' in svg
    empty = charts.switchboard({"case": {"id": "IR-2", "title": ""}, "agents": [], "lines": []})
    assert "No connections yet" in empty and "No agent keys" in empty


def test_price_keys_match_whatever_their_case():
    prices = {"GLM-4.5": {"input_per_mtok": 1.0, "output_per_mtok": 2.0}}
    assert metrics.price_for(prices, "glm-4.5")[0] == "GLM-4.5"
    assert metrics.price_for(prices, "z-ai/GLM-4.5-air")[0] == "GLM-4.5"
    assert metrics.price_for(prices, "glm-4.50") is None


def test_cumulative_cost_keeps_empty_hours_flat(parts):
    parts.repo.create_case("C9", "t", "auto", "admin")
    for ts in ("2026-12-31T02:10:00Z", "2026-12-31T05:20:00Z"):
        metrics.record_usage(parts.db, "C9", None, "query", 1000, model="claude-opus-5-5", out_tokens=10)
        with parts.db.tx() as c:
            c.execute("UPDATE usage SET ts=? WHERE id=(SELECT MAX(id) FROM usage)", (ts,))
    cum = metrics.summary(parts.db, case_id="C9")["tokens"]["cumulative"]
    assert [b["bucket"] for b in cum] == ["2026-12-31T02", "2026-12-31T03", "2026-12-31T04", "2026-12-31T05"]
    assert cum[1]["total_usd"] == cum[0]["total_usd"] == cum[2]["total_usd"] < cum[3]["total_usd"]


def test_cost_line_single_small_point_is_readable():
    svg = charts.line([("2027-01-01T02", 0.004)], "Cumulative cost", money=True)
    assert svg.count(">$0.0040<") == 1  # the max label once, not also stacked on the point's own label
    assert svg.count(">$0.00<") == 1  # the zero axis label only
    cx = float(re.search(r'<circle cx="([\d.]+)" cy="[\d.]+" r="3"', svg).group(1))
    assert cx > 200  # drawn at the latest end, clear of the axis labels on the left
