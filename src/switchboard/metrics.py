"""Token estimates and dashboard aggregations."""

from __future__ import annotations

import json
import re
import math
from datetime import datetime, timedelta
from urllib.parse import quote
from typing import Any

from .util import utcnow


# Approximates a BPE tokenizer without shipping one: words (camelCase split) ~1 token per 7 letters with the
# leading space folded in, digits in groups of 3, punctuation runs ~1 token per 2 characters, whitespace runs 1.
_TOKEN = re.compile(r" ?[A-Z]?[a-z]+| ?[A-Z]+(?![a-z])| ?\d{1,3}| ?[^\sA-Za-z\d]+|\s+")


def estimate_tokens(obj: Any) -> int:
    """Estimate only: no model tokenizer is available offline. Tracks JSON-heavy tool output better than chars/4."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, default=str)
    n = 0
    for m in _TOKEN.finditer(text):
        t = m.group()
        s = t.lstrip(" ") or t
        if s[0].isalpha() and s.isascii():
            n += 1 + (len(s) - 1) // 7
        elif s[0].isdigit() or s.isspace():
            n += 1
        else:
            n += (len(s) + 1) // 2
    return n


def record_usage(db, case_id: str, agent_key_id: int | None, tool: str, tokens: int,
                 query_id: str | None = None, model: str | None = None, out_tokens: int = 0) -> None:
    """tokens: what Switchboard returned (model input). out_tokens: the agent's call arguments (model output)."""
    with db.tx() as c:
        c.execute("INSERT INTO usage(case_id, agent_key_id, tool, query_id, est_tokens, out_tokens, model, ts) "
                  "VALUES(?,?,?,?,?,?,?,?)", (case_id, agent_key_id, tool, query_id, tokens, out_tokens, model, utcnow()))


# USD per million tokens, list prices from each vendor's own page (Claude: 2026-12-10, others: 2027-01-01).
# Cache reads default to 10% of input. Family keys price unknown versions. Editable in Settings.
# shortcut: long-context tiers and time-of-day rates are ignored (the base rate is used); fine for estimates.
DEFAULT_PRICES = {
    "claude-fable-5-2": {"input_per_mtok": 8.0, "output_per_mtok": 40.0, "cache_read_per_mtok": 0.20},
    "claude-fable-5-1": {"input_per_mtok": 10.0, "output_per_mtok": 50.0},
    "claude-fable-5": {"input_per_mtok": 10.0, "output_per_mtok": 50.0},
    "claude-fable": {"input_per_mtok": 8.0, "output_per_mtok": 40.0},
    "claude-mythos-5-2": {"input_per_mtok": 8.0, "output_per_mtok": 40.0, "cache_read_per_mtok": 0.20},
    "claude-mythos-5-1": {"input_per_mtok": 10.0, "output_per_mtok": 50.0},
    "claude-opus-5-6": {"input_per_mtok": 4.0, "output_per_mtok": 20.0, "cache_read_per_mtok": 0.20},
    "claude-opus-5-5": {"input_per_mtok": 4.0, "output_per_mtok": 20.0, "cache_read_per_mtok": 0.20},
    "claude-opus-5": {"input_per_mtok": 5.0, "output_per_mtok": 25.0},
    "claude-opus-4-8": {"input_per_mtok": 5.0, "output_per_mtok": 25.0},
    "claude-opus-4-7": {"input_per_mtok": 5.0, "output_per_mtok": 25.0},
    "claude-opus-4-6": {"input_per_mtok": 5.0, "output_per_mtok": 25.0},
    "claude-opus": {"input_per_mtok": 4.0, "output_per_mtok": 20.0},
    "claude-sonnet-5-6": {"input_per_mtok": 2.0, "output_per_mtok": 10.0, "cache_read_per_mtok": 0.10},
    "claude-sonnet-5-5": {"input_per_mtok": 2.0, "output_per_mtok": 10.0, "cache_read_per_mtok": 0.10},
    "claude-sonnet-5": {"input_per_mtok": 2.0, "output_per_mtok": 10.0},
    "claude-sonnet-4-6": {"input_per_mtok": 3.0, "output_per_mtok": 15.0},
    "claude-sonnet": {"input_per_mtok": 2.0, "output_per_mtok": 10.0},
    "claude-haiku-5-5": {"input_per_mtok": 0.10, "output_per_mtok": 0.50},
    "claude-haiku-4-5": {"input_per_mtok": 1.0, "output_per_mtok": 5.0},
    "claude-haiku": {"input_per_mtok": 0.10, "output_per_mtok": 0.50},
    # OpenAI (developers.openai.com/api/docs/pricing, read 2027-01-01; rates for prompts up to 272K)
    "gpt-6.3-astra": {"input_per_mtok": 8, "cache_read_per_mtok": 0.4, "output_per_mtok": 40},
    "gpt-6.2-astra": {"input_per_mtok": 8, "cache_read_per_mtok": 0.4, "output_per_mtok": 40},
    "gpt-6-astra": {"input_per_mtok": 10, "cache_read_per_mtok": 1.0, "output_per_mtok": 50},
    "gpt-6.2-sol": {"input_per_mtok": 2, "cache_read_per_mtok": 0.1, "output_per_mtok": 10},
    "gpt-6.1-sol": {"input_per_mtok": 2, "cache_read_per_mtok": 0.1, "output_per_mtok": 10},
    "gpt-6-sol": {"input_per_mtok": 2, "cache_read_per_mtok": 0.2, "output_per_mtok": 10},
    "gpt-6.1-terra": {"input_per_mtok": 1, "cache_read_per_mtok": 0.05, "output_per_mtok": 5},
    "gpt-6-luna": {"input_per_mtok": 0.1, "cache_read_per_mtok": 0.01, "output_per_mtok": 0.5},
    "gpt-5.6-sol": {"input_per_mtok": 5, "cache_read_per_mtok": 0.5, "output_per_mtok": 30},
    "gpt-5.6-terra": {"input_per_mtok": 2, "cache_read_per_mtok": 0.2, "output_per_mtok": 12},
    "gpt-5.6-luna": {"input_per_mtok": 0.2, "cache_read_per_mtok": 0.02, "output_per_mtok": 1.2},
    "gpt-5.5": {"input_per_mtok": 5, "cache_read_per_mtok": 0.5, "output_per_mtok": 30},
    "gpt-5.5-pro": {"input_per_mtok": 30, "cache_read_per_mtok": 30, "output_per_mtok": 180},
    "gpt-5.4": {"input_per_mtok": 2.5, "cache_read_per_mtok": 0.25, "output_per_mtok": 15},
    "gpt-5.4-pro": {"input_per_mtok": 30, "cache_read_per_mtok": 30, "output_per_mtok": 180},
    "gpt-5.4-mini": {"input_per_mtok": 0.75, "cache_read_per_mtok": 0.075, "output_per_mtok": 4.5},
    "gpt-5.4-nano": {"input_per_mtok": 0.2, "cache_read_per_mtok": 0.02, "output_per_mtok": 1.25},
    "gpt-5.2": {"input_per_mtok": 1.75, "cache_read_per_mtok": 0.175, "output_per_mtok": 14},
    "gpt-5.2-pro": {"input_per_mtok": 21, "cache_read_per_mtok": 21, "output_per_mtok": 168},
    "gpt-5.1": {"input_per_mtok": 1.25, "cache_read_per_mtok": 0.125, "output_per_mtok": 10},
    "gpt-4.1": {"input_per_mtok": 2, "cache_read_per_mtok": 0.5, "output_per_mtok": 8},
    "gpt-4.1-mini": {"input_per_mtok": 0.4, "cache_read_per_mtok": 0.1, "output_per_mtok": 1.6},
    "gpt-4o": {"input_per_mtok": 2.5, "cache_read_per_mtok": 1.25, "output_per_mtok": 10},
    "gpt-4o-mini": {"input_per_mtok": 0.15, "cache_read_per_mtok": 0.075, "output_per_mtok": 0.6},
    # Z.ai GLM (docs.z.ai pricing, international USD)
    "glm-5.4": {"input_per_mtok": 1.4, "cache_read_per_mtok": 0.26, "output_per_mtok": 4.4},
    "glm-5.3": {"input_per_mtok": 1.4, "cache_read_per_mtok": 0.26, "output_per_mtok": 4.4},
    "glm-5.2": {"input_per_mtok": 1.4, "cache_read_per_mtok": 0.26, "output_per_mtok": 4.4},
    "glm-5.1": {"input_per_mtok": 1.4, "cache_read_per_mtok": 0.26, "output_per_mtok": 4.4},
    "glm-5": {"input_per_mtok": 1.0, "cache_read_per_mtok": 0.2, "output_per_mtok": 3.2},
    "glm-5.3-flashx": {"input_per_mtok": 0.37, "cache_read_per_mtok": 0.075, "output_per_mtok": 1.25},
    "glm-5.3-flash": {"input_per_mtok": 0.15, "cache_read_per_mtok": 0.03, "output_per_mtok": 0.5},
    "glm-4.7": {"input_per_mtok": 0.6, "cache_read_per_mtok": 0.11, "output_per_mtok": 2.2},
    "glm-4.6": {"input_per_mtok": 0.6, "cache_read_per_mtok": 0.11, "output_per_mtok": 2.2},
    "glm-4.5": {"input_per_mtok": 0.6, "cache_read_per_mtok": 0.11, "output_per_mtok": 2.2},
    "glm-4.5-air": {"input_per_mtok": 0.2, "cache_read_per_mtok": 0.03, "output_per_mtok": 1.1},
    "glm-4.7-flashx": {"input_per_mtok": 0.07, "cache_read_per_mtok": 0.01, "output_per_mtok": 0.4},
    "glm-4.7-flash": {"input_per_mtok": 0, "cache_read_per_mtok": 0, "output_per_mtok": 0},
    "glm-4.5-flash": {"input_per_mtok": 0, "cache_read_per_mtok": 0, "output_per_mtok": 0},
    # Moonshot Kimi: NOT confirmed on platform.kimi.ai (prices from third-party listings, Dec 2026); check before relying
    "kimi-k3.1-pro": {"input_per_mtok": 2.0, "cache_read_per_mtok": 0.2, "output_per_mtok": 10},
    "kimi-k3.1-pro-highspeed": {"input_per_mtok": 4.0, "cache_read_per_mtok": 0.2, "output_per_mtok": 20},
    "kimi-k3.2-flash": {"input_per_mtok": 0.3, "cache_read_per_mtok": 0.03, "output_per_mtok": 1.2},
    # DeepSeek (api-docs.deepseek.com): peak rates; off-peak is half
    "deepseek-flash": {"input_per_mtok": 0.3, "cache_read_per_mtok": 0.006, "output_per_mtok": 1.2},
    "deepseek-v4-flash": {"input_per_mtok": 0.3, "cache_read_per_mtok": 0.006, "output_per_mtok": 1.2},
    "deepseek-v4-pro": {"input_per_mtok": 1.32, "cache_read_per_mtok": 0.044, "output_per_mtok": 3.96},
    # Google Gemini (aistudio.google.com/docs/pricing; 3.1 Pro rate for prompts up to 200K)
    "gemini-4-carbon": {"input_per_mtok": 4, "cache_read_per_mtok": 0.2, "output_per_mtok": 20},
    "gemini-4-neon": {"input_per_mtok": 3, "cache_read_per_mtok": 0.15, "output_per_mtok": 15},
    "gemini-4-hydrogen": {"input_per_mtok": 1.5, "cache_read_per_mtok": 0.075, "output_per_mtok": 7.5},
    "gemini-helium": {"input_per_mtok": 1.5, "cache_read_per_mtok": 0.075, "output_per_mtok": 7.5},
    "gemini-3.1-pro-preview": {"input_per_mtok": 2, "cache_read_per_mtok": 0.2, "output_per_mtok": 12},
    "gemini-3.8-flash": {"input_per_mtok": 1.5, "cache_read_per_mtok": 0.15, "output_per_mtok": 7.5},
    "gemini-3.6-flash": {"input_per_mtok": 1.5, "cache_read_per_mtok": 0.15, "output_per_mtok": 7.5},
    "gemini-3-flash-preview": {"input_per_mtok": 0.5, "cache_read_per_mtok": 0.05, "output_per_mtok": 3},
    "gemini-3.5-flash-lite": {"input_per_mtok": 0.3, "cache_read_per_mtok": 0.03, "output_per_mtok": 2.5},
    "gemini-3.1-flash-lite": {"input_per_mtok": 0.25, "cache_read_per_mtok": 0.025, "output_per_mtok": 1.5},
    "gemini-2.5-flash-lite": {"input_per_mtok": 0.1, "cache_read_per_mtok": 0.01, "output_per_mtok": 0.4},
    # xAI Grok (docs.grok.com; rates below the long-context threshold)
    "grok-5-beta": {"input_per_mtok": 1, "cache_read_per_mtok": 0.1, "output_per_mtok": 3},
    "grok-4.7": {"input_per_mtok": 2, "cache_read_per_mtok": 0.5, "output_per_mtok": 6},
    "grok-4.6": {"input_per_mtok": 2, "cache_read_per_mtok": 0.5, "output_per_mtok": 6},
    "grok-4.5": {"input_per_mtok": 2, "cache_read_per_mtok": 0.3, "output_per_mtok": 6},
    "grok-4.3": {"input_per_mtok": 1.25, "cache_read_per_mtok": 0.2, "output_per_mtok": 2.5},
    "grok-4.20": {"input_per_mtok": 1.25, "cache_read_per_mtok": 0.2, "output_per_mtok": 2.5},
    # Mistral (docs.mistral.ai pricing; ids are the page's slugs)
    "mistral-large-4": {"input_per_mtok": 0.7, "cache_read_per_mtok": 0.07, "output_per_mtok": 2.1},
    "mistral-small-4": {"input_per_mtok": 0.15, "cache_read_per_mtok": 0.015, "output_per_mtok": 0.6},
    "magistral-medium": {"input_per_mtok": 2, "cache_read_per_mtok": 0.2, "output_per_mtok": 5},
    "magistral-small": {"input_per_mtok": 0.5, "cache_read_per_mtok": 0.05, "output_per_mtok": 1.5},
    # Alibaba Qwen (Model Studio international, 2026-12-31; cache reads assumed 10% of input)
    "qwen4-max": {"input_per_mtok": 1.5, "cache_read_per_mtok": 0.15, "output_per_mtok": 4.5},
    "qwen3.8-max": {"input_per_mtok": 2, "cache_read_per_mtok": 0.2, "output_per_mtok": 6},
    "qwen3.7-max": {"input_per_mtok": 2.5, "cache_read_per_mtok": 0.25, "output_per_mtok": 7.5},
    "qwen-max": {"input_per_mtok": 1.6, "cache_read_per_mtok": 0.16, "output_per_mtok": 6.4},
    "qwen3.7-plus": {"input_per_mtok": 0.4, "cache_read_per_mtok": 0.04, "output_per_mtok": 1.6},
    "qwen3.6-plus": {"input_per_mtok": 0.5, "cache_read_per_mtok": 0.05, "output_per_mtok": 3},
    "qwen-plus": {"input_per_mtok": 0.4, "cache_read_per_mtok": 0.04, "output_per_mtok": 1.2},
    "qwen3.8-flash": {"input_per_mtok": 0.15, "cache_read_per_mtok": 0.015, "output_per_mtok": 0.47},
    "qwen-flash": {"input_per_mtok": 0.05, "cache_read_per_mtok": 0.005, "output_per_mtok": 0.4},
}
DEFAULT_MODEL = "claude-opus-5-6"
SESSION_GAP_SECONDS = 30 * 60  # a pause this long is taken as a new agent session (empty context)
CONTEXT_CAP = 150_000  # compaction trims context around here, so re-reads stop growing


def price_for(prices: dict, model: str | None) -> tuple[str, dict] | None:
    """Exact model id, else the longest price key it starts with at a separator (vendor prefixes ignored)."""
    if not model:
        return None
    m = model.strip().lower()
    i = m.find("claude-")
    m = m[i:] if i > 0 else m.rsplit("/", 1)[-1]  # us.anthropic.claude-..., openai/gpt-..., x-ai/grok-...
    lower = {k.lower(): k for k in prices}  # rows typed in Settings or old tables may have capitals
    if m in lower:
        return lower[m], prices[lower[m]]
    # claude-opus-5-5 prices claude-opus-5-5-20260601 and claude-opus-5-5[1m], never claude-opus-5-50
    keys = [k for lk, k in lower.items() if len(m) > len(lk) and m.startswith(lk) and not m[len(lk)].isalnum()]
    k = max(keys, key=len, default=None)
    return (k, prices[k]) if k else None


def with_builtin_prices(prices: dict) -> dict:
    """The built-in table plus the analyst's own rows; their edits win."""
    return {**DEFAULT_PRICES, **(prices or {})}


def _rates(p: dict) -> tuple[float, float, float]:
    """USD per token: input, output (default 5x input), cache read (default 10% of input)."""
    i = float(p["input_per_mtok"]) / 1_000_000
    o = float(p.get("output_per_mtok", p["input_per_mtok"] * 5)) / 1_000_000
    c = float(p.get("cache_read_per_mtok", p["input_per_mtok"] * 0.1)) / 1_000_000
    return i, o, c


def prices_and_default(db) -> tuple[dict, str]:
    prices = _setting(db, "model_prices", DEFAULT_PRICES) or DEFAULT_PRICES
    model = _setting(db, "cost_model", None)
    if model not in prices:
        model = DEFAULT_MODEL if DEFAULT_MODEL in prices else next(iter(prices))
    return prices, model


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
    hourly = q(f"SELECT substr(q.created_at,1,13), q.status, COUNT(*) {base} GROUP BY 1, 2 ORDER BY 1", a).fetchall()
    unit, over_time = _fill_buckets(hourly)
    durs = sorted(r[0] for r in q(f"SELECT q.duration_ms {base} AND q.status='succeeded' AND q.duration_ms IS NOT NULL", a))
    pct = lambda p: durs[max(math.ceil(p * len(durs)) - 1, 0)] if durs else None  # nearest rank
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
    prices, default = prices_and_default(db)
    rows = q(f"SELECT u.agent_key_id, k.label, u.case_id, u.model, u.tool, COALESCE(u.est_tokens,0), "
             f"COALESCE(u.out_tokens,0), u.ts {ubase} ORDER BY u.ts, u.id", tuple(ua)).fetchall()
    tokens = _token_costs(rows, prices, default)
    rw, ra = ["1=1"], []
    for col, val in (("r.case_id", case_id), ("r.agent_key_id", agent_key_id)):
        if val is not None:
            rw.append(f"{col}=?")
            ra.append(val)
    if since:
        rw.append("r.ts>=?")
        ra.append(since)
    if until:
        rw.append("r.ts<?")
        ra.append(until)
    rep = q("SELECT r.agent_key_id, k.label, r.case_id, r.model, r.input_tokens, r.output_tokens, "
            "r.cache_read_tokens, r.cache_write_tokens, r.cost_usd FROM reported_usage r "
            f"LEFT JOIN agent_key k ON k.id=r.agent_key_id WHERE {' AND '.join(rw)} ORDER BY r.id", tuple(ra)).fetchall()
    return {"reported": _reported(rep, prices, default),"by_status": by_status, "by_platform": by_platform, "by_connection": by_connection,
            "over_time": over_time, "bucket": unit, "top_refusals": top("refused"), "top_errors": top("failed"),
            "duration_ms": {"p50": pct(0.5), "p95": pct(0.95), "count": len(durs)}, "tokens": tokens}


def _fill_buckets(hourly) -> tuple[str, list[dict]]:
    """Status counts per hour, or per day past 3 days, with empty buckets kept so gaps show as gaps."""
    if not hourly:
        return "hour", []
    first = datetime.fromisoformat(hourly[0][0] + ":00")
    last = datetime.fromisoformat(hourly[-1][0] + ":00")
    daily = (last - first) > timedelta(days=3)
    step, width = (timedelta(days=1), 10) if daily else (timedelta(hours=1), 13)
    out: dict[str, dict] = {}
    t = first.replace(hour=0) if daily else first
    while t <= last:
        key = t.isoformat()[:width]
        out[key] = {"bucket": key}
        t += step
    for b, st, n in hourly:
        d = out[b[:width]]
        d[st] = d.get(st, 0) + n
    return ("day" if daily else "hour"), list(out.values())


def _reported(rows, prices: dict, default: str) -> dict:
    """Reported usage per agent key. Where the agent's tool reported a cost (Claude Code's cost metric), that is the
    cost; otherwise its tokens are priced at the model's rates (cache writes at 1.25x input, the 5-minute rate)."""
    fallback = prices.get(default) or next(iter(prices.values()))
    agents: dict = {}
    for kid, label, case_id, model, tin, tout, tcr, tcw, cost in rows:
        a = agents.setdefault((kid, case_id), {"agent_key_id": kid, "label": label, "case_id": case_id,
                                               "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0,
                                               "cache_write_tokens": 0, "priced_usd": 0.0, "stated_usd": None})
        found = price_for(prices, model)
        ri, ro, rc = _rates(found[1] if found else fallback)
        a["input_tokens"] += tin or 0
        a["output_tokens"] += tout or 0
        a["cache_read_tokens"] += tcr or 0
        a["cache_write_tokens"] += tcw or 0
        a["priced_usd"] += (tin or 0) * ri + (tout or 0) * ro + (tcr or 0) * rc + (tcw or 0) * ri * 1.25
        if cost is not None:
            a["stated_usd"] = (a["stated_usd"] or 0.0) + cost
    per = []
    for a in agents.values():
        a["cost_usd"] = a["stated_usd"] if a["stated_usd"] is not None else a["priced_usd"]
        per.append(a)
    per.sort(key=lambda a: -a["cost_usd"])
    tot = lambda f: sum(a[f] for a in per)  # noqa: E731
    return {"has_data": bool(per), "cost_usd": tot("cost_usd"), "input_tokens": tot("input_tokens"),
            "output_tokens": tot("output_tokens"), "cache_read_tokens": tot("cache_read_tokens"),
            "cache_write_tokens": tot("cache_write_tokens"), "per_agent": per}


def _token_costs(rows, prices: dict, default: str) -> dict:
    """Cost per usage row at the price of the model that made the call.

    Three parts, all estimates: results the model read (input price), calls it wrote (output price), and
    re-reading earlier results on each later turn of the same session (cache-read price, context capped).
    shortcut: walks every usage row in Python; move to SQL window functions past ~1M rows.
    """
    def bucket(d: dict, key, **init) -> dict:
        return d.setdefault(key, {**init, "tokens": 0, "out_tokens": 0, "reread_tokens": 0, "cost_usd": 0.0,
                                  "in_cost_usd": 0.0, "out_cost_usd": 0.0, "context_cost_usd": 0.0})

    agents, cases, models, by_tool, over_time = {}, {}, {}, {}, {}
    carry, last = {}, {}
    fallback = prices.get(default) or next(iter(prices.values()))
    for kid, label, case_id, model, tool, tin, tout, ts in rows:
        found = price_for(prices, model)
        name, p = (model, found[1]) if found else ((model or f"{default} (default)"), fallback)
        ri, ro, rc = _rates(p)
        k = (kid, case_id)
        t = datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
        if k in last and t and last[k] and (t - last[k]).total_seconds() > SESSION_GAP_SECONDS:
            carry[k] = 0
        reread = carry.get(k, 0) if tout else 0  # a call row is a model turn that re-reads its context
        carry[k], last[k] = min(carry.get(k, 0) + tin + tout, CONTEXT_CAP), t
        direct, ctx = tin * ri + tout * ro, reread * rc
        targets = [bucket(agents, k, agent_key_id=kid, label=label, case_id=case_id),
                   bucket(cases, case_id, case_id=case_id),
                   bucket(models, name, model=name, priced_as=found[0] if found else default)]
        for b in targets:
            b["tokens"] += tin
            b["out_tokens"] += tout
            b["reread_tokens"] += reread
            b["cost_usd"] += direct
            b["in_cost_usd"] += tin * ri
            b["out_cost_usd"] += tout * ro
            b["context_cost_usd"] += ctx
        by_tool[tool] = by_tool.get(tool, 0) + tin
        if ts:
            ob = over_time.setdefault(ts[:13], {"bucket": ts[:13], "cost_usd": 0.0, "context_cost_usd": 0.0})
            ob["cost_usd"] += direct
            ob["context_cost_usd"] += ctx
    order = lambda d: sorted(d.values(), key=lambda b: -(b["cost_usd"] + b["context_cost_usd"]))
    tot = lambda f: sum(b[f] for b in cases.values())
    run, cumulative = 0.0, []
    if over_time:  # every hour (or day, past 3 days) from first to last use, so quiet spells show as flat
        keys = sorted(over_time)
        first, last = (datetime.fromisoformat(k + ":00") for k in (keys[0], keys[-1]))
        daily = (last - first) > timedelta(days=3)
        step, width = (timedelta(days=1), 10) if daily else (timedelta(hours=1), 13)
        per: dict[str, float] = {}
        for k in keys:
            per[k[:width]] = per.get(k[:width], 0.0) + over_time[k]["cost_usd"] + over_time[k]["context_cost_usd"]
        t = first.replace(hour=0) if daily else first
        while t <= last:
            run += per.get(t.isoformat()[:width], 0.0)
            cumulative.append({"bucket": t.isoformat()[:width], "total_usd": run})
            t += step
    return {"total": tot("tokens"), "out_total": tot("out_tokens"), "reread_total": tot("reread_tokens"),
            "cost_usd": tot("cost_usd"), "context_cost_usd": tot("context_cost_usd"),
            "cost_with_context_usd": tot("cost_usd") + tot("context_cost_usd"), "model": default,
            "per_agent": order(agents), "per_case": order(cases), "by_model": order(models),
            "by_tool": dict(sorted(by_tool.items(), key=lambda kv: -kv[1])), "cost_over_time": list(over_time.values()),
            "cumulative": cumulative, "in_cost_usd": tot("in_cost_usd"), "out_cost_usd": tot("out_cost_usd")}


LIVE_SECONDS = 120  # a line with a query running, or one that finished this recently, is drawn as carrying traffic
LINE_STATES = {"ok": "ok", "needs_reauth": "needs sign-in"}


def switchboard(db, case_id: str) -> dict:
    """Who is plugged into one case: active agent keys on one side, connections (with live traffic) on the other."""
    conn = db.conn
    case = dict(conn.execute("SELECT id, title, status, approval_mode FROM case_ WHERE id=?", (case_id,)).fetchone())
    now = utcnow()
    agents = [{"label": r["label"] or f"key {r['id']}", "model": r["model"], "last_used_at": r["last_used_at"]}
              for r in conn.execute("SELECT id, label, model, last_used_at FROM agent_key WHERE case_id=? AND "
                                    "revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY id",
                                    (case_id, now))]
    since = (datetime.fromisoformat(now.replace("Z", "+00:00")) - timedelta(seconds=LIVE_SECONDS)).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")
    lines = []
    for r in conn.execute(
            "SELECT cn.name, cn.platform, cn.status, cn.status_detail, COUNT(q.id) AS n, "
            "SUM(q.status='pending_approval') AS pending, SUM(q.status IN ('queued','running','checking')) AS busy, "
            "SUM(COALESCE(q.finished_at, '') >= ?) AS recent, MAX(q.created_at) AS last "
            "FROM connection cn LEFT JOIN query q ON q.connection_id=cn.id AND q.case_id=cn.case_id "
            "WHERE cn.case_id=? GROUP BY cn.id ORDER BY cn.name", (since, case_id)):
        ok = r["status"] == "ok"
        lines.append({"name": r["name"], "platform": r["platform"], "state": LINE_STATES.get(r["status"], r["status"]),
                      "detail": r["status_detail"], "queries": r["n"], "pending": r["pending"] or 0,
                      "live": ok and bool(r["busy"] or r["recent"]), "last": r["last"],
                      "url": f"/cases/{quote(case_id)}/connections/{quote(r['name'])}"})
    return {"case": case, "agents": agents, "lines": lines}
