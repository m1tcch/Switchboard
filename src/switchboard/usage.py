"""Reported token usage, over the estimate: counts the agent sends with report_usage, or Claude Code's own
OpenTelemetry metrics (claude_code.token.usage, claude_code.cost.usage) posted to /v1/metrics on the agent port.

Claude Code setup: CLAUDE_CODE_ENABLE_TELEMETRY=1, OTEL_METRICS_EXPORTER=otlp, OTEL_EXPORTER_OTLP_PROTOCOL=http/json,
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:8765, OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer sbk_...
"""

from __future__ import annotations

from datetime import datetime, timezone

from .util import SwitchboardError, utcnow

TYPES = {"input": "input_tokens", "output": "output_tokens", "cacheRead": "cache_read_tokens",
         "cacheCreation": "cache_write_tokens"}
MAX = 10**10


def record(db, case_id: str, agent_key_id: int | None, source: str, model: str | None = None, input_tokens: int = 0,
           output_tokens: int = 0, cache_read_tokens: int = 0, cache_write_tokens: int = 0,
           cost_usd: float | None = None, ts: str | None = None) -> None:
    with db.tx() as c:
        c.execute("INSERT INTO reported_usage(case_id, agent_key_id, source, model, input_tokens, output_tokens, "
                  "cache_read_tokens, cache_write_tokens, cost_usd, ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (case_id, agent_key_id, source, model, input_tokens, output_tokens, cache_read_tokens,
                   cache_write_tokens, cost_usd, ts or utcnow()))


def check_counts(**counts) -> dict:
    out = {}
    for k, v in counts.items():
        if v is None:
            continue
        if k == "cost_usd":
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 <= v < 1e6:
                raise SwitchboardError("cost_usd must be a number from 0 to 1,000,000.")
            out[k] = float(v)
        elif not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < MAX:
            raise SwitchboardError(f"{k} must be a whole number of tokens, 0 or more.")
        else:
            out[k] = v
    return out


def _attrs(items) -> dict:
    out = {}
    for a in items or []:
        v = a.get("value") or {}
        out[a.get("key")] = v.get("stringValue", v.get("intValue", v.get("doubleValue")))
    return out


def _ts(nanos) -> str:
    try:
        return datetime.fromtimestamp(int(nanos) / 1e9, timezone.utc).isoformat(timespec="milliseconds") \
            .replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        return utcnow()


def ingest_otlp(db, agent: dict, body: dict) -> int:
    """Store the Claude Code token and cost points of one OTLP/JSON export. Returns how many were stored."""
    if not isinstance(body, dict) or not isinstance(body.get("resourceMetrics", []), list):
        raise SwitchboardError("not an OTLP metrics export (resourceMetrics missing)")
    n = 0
    for rm in body.get("resourceMetrics") or []:
        res = _attrs((rm.get("resource") or {}).get("attributes"))
        for sm in rm.get("scopeMetrics") or []:
            for m in sm.get("metrics") or []:
                name = m.get("name")
                if name not in ("claude_code.token.usage", "claude_code.cost.usage"):
                    continue
                data = m.get("sum") or {}
                cumulative = data.get("aggregationTemporality") == 2
                for dp in data.get("dataPoints") or []:
                    at = {**res, **_attrs(dp.get("attributes"))}
                    value = float(dp.get("asDouble", dp.get("asInt", 0)) or 0)
                    if value < 0:
                        continue
                    kind = "cost" if name == "claude_code.cost.usage" else TYPES.get(at.get("type"))
                    if kind is None:
                        continue
                    if cumulative:  # keep the last total per series and store the difference
                        series = "|".join(str(x) for x in (name, at.get("model"), at.get("type"), at.get("session.id"),
                                                           dp.get("startTimeUnixNano")))
                        with db.tx() as c:
                            prev = c.execute("SELECT value FROM otel_state WHERE agent_key_id=? AND series=?",
                                             (agent["id"], series)).fetchone()
                            c.execute("INSERT INTO otel_state(agent_key_id, series, value) VALUES(?,?,?) "
                                      "ON CONFLICT(agent_key_id, series) DO UPDATE SET value=excluded.value",
                                      (agent["id"], series, value))
                        last = prev[0] if prev else 0.0
                        value = value - last if value >= last else value  # a restart starts the count again
                    if value == 0:
                        continue
                    fields = {"cost_usd": value} if kind == "cost" else {kind: int(round(value))}
                    record(db, agent["case_id"], agent["id"], "otel", at.get("model"), ts=_ts(dp.get("timeUnixNano")),
                           **fields)
                    n += 1
    return n
