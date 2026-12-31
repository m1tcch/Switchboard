"""Token estimates and dashboard aggregations."""

from __future__ import annotations

import json
import math
from typing import Any

from .util import utcnow


def estimate_tokens(obj: Any) -> int:
    """Estimate only: characters of the JSON tool response / 4."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, default=str)
    return math.ceil(len(text) / 4)


def record_usage(db, case_id: str, agent_key_id: int | None, tool: str, tokens: int,
                 query_id: str | None = None) -> None:
    with db.tx() as c:
        c.execute("INSERT INTO usage(case_id, agent_key_id, tool, query_id, est_tokens, ts) VALUES(?,?,?,?,?,?)",
                  (case_id, agent_key_id, tool, query_id, tokens, utcnow()))

# USD per million input tokens; agent responses are input to the model. Editable in Settings.
DEFAULT_PRICES = {"claude-opus": {"input_per_mtok": 5.0}, "claude-sonnet": {"input_per_mtok": 3.0},
                  "claude-haiku": {"input_per_mtok": 1.0}}


def _setting(db, key: str, default: Any) -> Any:
    r = db.conn.execute("SELECT value_json FROM setting WHERE key=?", (key,)).fetchone()
    return json.loads(r[0]) if r else default


def summary(db, case_id: str | None = None, connection: str | None = None, group_id: str | None = None,
            agent_key_id: int | None = None, since: str | None = None, until: str | None = None) -> dict:
    """Dashboard numbers for the filters given (all optional; ISO timestamps compare as text)."""
    where, args = ["1=1"], []
    for col, val in (("q.case_id", case_id), ("cn.name", connection), ("q.group_id", group_id),
                     ("q.agent_key_id", agent_key_id)):
        if val is not None:
            where.append(f"{col}=?")
            args.append(val)
    if since:
        where.append("q.created_at>=?")
        args.append(since)
    if until:
        where.append("q.created_at<?")
        args.append(until)
    base = f"FROM query q LEFT JOIN connection cn ON cn.id=q.connection_id WHERE {' AND '.join(where)}"
    a = tuple(args)
    q = db.conn.execute

    by_status = {r[0]: r[1] for r in q(f"SELECT q.status, COUNT(*) {base} GROUP BY q.status ORDER BY 2 DESC", a)}
    agg = ("COUNT(*) AS queries, COALESCE(SUM(q.row_count),0) AS rows, COALESCE(SUM(q.bytes),0) AS bytes, "
           "SUM(q.status='succeeded') AS succeeded, SUM(q.status='failed') AS failed, "
           "SUM(q.status='refused') AS refused")
    by_platform = [dict(r) for r in q(f"SELECT cn.platform AS platform, {agg} {base} GROUP BY cn.platform "
                                      "ORDER BY queries DESC", a)]
    by_connection = [dict(r) for r in q(f"SELECT q.case_id AS case_id, cn.name AS connection, cn.platform AS platform, "
                                        f"{agg} {base} GROUP BY q.case_id, cn.name ORDER BY queries DESC", a)]
    buckets: dict[str, dict] = {}
    for b, st, n in q(f"SELECT substr(q.created_at,1,13), q.status, COUNT(*) {base} GROUP BY 1, 2 ORDER BY 1", a):
        buckets.setdefault(b, {"bucket": b})[st] = n
    reasons = ("CASE WHEN q.refusal_check IS NOT NULL THEN q.refusal_check || ': ' || COALESCE(q.error,'') "
               "ELSE COALESCE(q.error,'') END")
    top = lambda st: [{"reason": r[0], "count": r[1]} for r in
                      q(f"SELECT {reasons}, COUNT(*) {base} AND q.status=? GROUP BY 1 ORDER BY 2 DESC LIMIT 10", a + (st,))]

    uw, ua = ["1=1"], []
    for col, val in (("u.case_id", case_id), ("u.agent_key_id", agent_key_id)):
        if val is not None:
            uw.append(f"{col}=?")
            ua.append(val)
    if connection is not None or group_id is not None:  # usage tied to queries in scope only
        uw.append(f"u.query_id IN (SELECT q.id {base} AND q.case_id=u.case_id)")
        ua.extend(args)
    if since:
        uw.append("u.ts>=?")
        ua.append(since)
    if until:
        uw.append("u.ts<?")
        ua.append(until)
    ubase = f"FROM usage u LEFT JOIN agent_key k ON k.id=u.agent_key_id WHERE {' AND '.join(uw)}"
    prices = _setting(db, "model_prices", DEFAULT_PRICES) or DEFAULT_PRICES
    model = _setting(db, "cost_model", None)
    if model not in prices:
        model = next(iter(prices))
    rate = float(prices[model]["input_per_mtok"]) / 1_000_000
    ut = tuple(ua)
    total = q(f"SELECT COALESCE(SUM(u.est_tokens),0) {ubase}", ut).fetchone()[0]
    per_agent = [{"agent_key_id": r[0], "label": r[1], "case_id": r[2], "tokens": r[3], "cost_usd": r[3] * rate}
                 for r in q(f"SELECT u.agent_key_id, k.label, u.case_id, SUM(u.est_tokens) {ubase} "
                            "GROUP BY u.agent_key_id, u.case_id ORDER BY 4 DESC", ut)]
    per_case = [{"case_id": r[0], "tokens": r[1], "cost_usd": r[1] * rate}
                for r in q(f"SELECT u.case_id, SUM(u.est_tokens) {ubase} GROUP BY u.case_id ORDER BY 2 DESC", ut)]
    by_tool = {r[0]: r[1] for r in q(f"SELECT u.tool, SUM(u.est_tokens) {ubase} GROUP BY u.tool ORDER BY 2 DESC", ut)}
    return {"by_status": by_status, "by_platform": by_platform, "by_connection": by_connection,
            "over_time": list(buckets.values()), "top_refusals": top("refused"), "top_errors": top("failed"),
            "tokens": {"total": total, "cost_usd": total * rate, "model": model, "per_agent": per_agent,
                       "per_case": per_case, "by_tool": by_tool}}
