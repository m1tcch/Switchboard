"""Large results arrive in pages: nothing is withheld, the agent pulls the rest with get_query."""
import httpx
import pytest

from test_engine import make
from switchboard.util import SwitchboardError

ROWS = [{"n": i, "host": f"h{i % 7}", "cmd": "x" * 40} for i in range(1200)]


def big(req):
    return httpx.Response(200, json={"rows": ROWS})


def test_first_page_then_the_rest(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=big)
    out = eng.submit(agent, "c1", "q", "p")
    assert out["status"] == "succeeded" and out["row_count"] == 1200
    assert len(out["rows"]) == 500 and out["rows"][0]["n"] == 0
    assert (out["next_offset"], out["rows_remaining"]) == (500, 700)
    assert "get_query" in out["paging"]
    p2 = eng.get(agent, out["query_id"], offset=500)
    assert [r["n"] for r in p2["rows"]][:2] == [500, 501] and p2["next_offset"] == 1000
    p3 = eng.get(agent, out["query_id"], offset=1000)
    assert len(p3["rows"]) == 200 and "next_offset" not in p3 and p3["rows_remaining"] == 0


def test_limit_zero_returns_everything(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=big)
    qid = eng.submit(agent, "c1", "q", "p")["query_id"]
    out = eng.get(agent, qid, limit=0)
    assert len(out["rows"]) == 1200 and "next_offset" not in out


def test_chosen_columns_only(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=big)
    qid = eng.submit(agent, "c1", "q", "p")["query_id"]
    out = eng.get(agent, qid, limit=3, columns=["host", "n"])
    assert out["columns"] == ["host", "n"] and out["rows"][0] == {"host": "h0", "n": 0}
    with pytest.raises(SwitchboardError, match="cmd, host, n"):
        eng.get(agent, qid, columns=["nope"])


def test_page_size_is_a_query_limit_setting(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=big)
    parts.repo.update_case("CASE1", "admin", policy={"page_rows": 100})
    out = eng.submit(agent, "c1", "q", "p")
    assert len(out["rows"]) == 100 and out["next_offset"] == 100


def test_small_results_come_whole(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=lambda r: httpx.Response(200, json={"rows": ROWS[:3]}))
    out = eng.submit(agent, "c1", "q", "p")
    assert len(out["rows"]) == 3 and "next_offset" not in out and "paging" not in out


def test_each_page_is_estimated_on_its_own(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, handler=big)
    first = eng.submit(agent, "c1", "q", "p")
    whole = eng.get(agent, first["query_id"], limit=0)
    assert first["est_tokens"] < whole["est_tokens"] / 2
