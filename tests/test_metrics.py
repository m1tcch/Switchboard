import pytest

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
    assert "smoke-agent (SMOKE…" in svg and "<title>smoke-agent (SMOKE-1-LONG-CASE): 5</title>" in svg


def test_time_axis_labels_do_not_overlap():
    import re
    buckets = [{"bucket": f"2026-12-30T{h:02d}", "succeeded": 1} for h in range(12)]
    svg = charts.stacked_time(buckets, ["succeeded"])
    xs = [float(x) for x in re.findall(r'<text x="([\d.]+)" y="[\d.]+" [^>]*>[\d-]+ \d\dh</text>', svg)]
    assert len(xs) >= 2 and all(b - a >= 62 for a, b in zip(xs, xs[1:]))
