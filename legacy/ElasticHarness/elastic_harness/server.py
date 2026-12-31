"""MCP server exposing READ-ONLY, AUDITED Elastic query tools to the agent.

The agent never sees credentials, never builds raw URLs, and has no tool to approve hypotheses or
confirm findings. Every tool call is written to the case's HMAC-chained audit log.
"""

from __future__ import annotations

import json
from typing import Any

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP

from .audit import AGENT_ACTOR
from .case import Case
from .client import PRIV_CHECK_BODY, PRIV_CHECK_PATH, es_quote_id, es_quote_index, parse_privileges
from .config import get_profile
from .guard import SEARCH_BODY_KEYS, ReadOnlyViolation
from .session import active_case, client_for

mcp = FastMCP(
    "elastic-harness",
    instructions=(
        "Read-only, fully audited Elasticsearch/Kibana query harness for an investigation. "
        "Every query needs a 'purpose'. Propose hypotheses with propose_hypothesis; a HUMAN approves "
        "them. Record conclusions ONLY with record_finding against an approved hypothesis, citing "
        "query ids and specific documents/aggregations/counts/ES|QL rows. Never state a conclusion "
        "as fact unless it is a recorded finding; label everything else as unverified. Absence of "
        "results means absence in the queried data only."
    ),
)

RESPONSE_CHAR_BUDGET = 60_000
PER_DOC_CHARS = 4_000


def _clip(obj: Any, limit: int) -> Any:
    s = json.dumps(obj, ensure_ascii=False, default=str)
    if len(s) <= limit:
        return obj
    return {"_truncated": True, "_chars": len(s), "preview": s[:limit]}


def _compact_hits(hits: list[dict[str, Any]], budget: int) -> tuple[list[dict[str, Any]], int]:
    out, used = [], 0
    for h in hits:
        item = {"_index": h.get("_index"), "_id": h.get("_id")}
        if "sort" in h:
            item["sort"] = h["sort"]
        if "_source" in h:
            item["_source"] = _clip(h["_source"], PER_DOC_CHARS)
        if "fields" in h:
            item["fields"] = _clip(h["fields"], PER_DOC_CHARS)
        if "highlight" in h:
            item["highlight"] = h["highlight"]
        n = len(json.dumps(item, ensure_ascii=False, default=str))
        if out and used + n > budget:
            break
        out.append(item)
        used += n
    return out, len(hits) - len(out)


def _present(qid: str, status: int, data: Any) -> dict[str, Any]:
    res: dict[str, Any] = {"query_id": qid, "http_status": status,
                           "note": "Full response stored as audited evidence; cite this query_id in findings."}
    if not isinstance(data, dict):
        res["body"] = _clip(data, RESPONSE_CHAR_BUDGET)
        return res
    if status != 200:
        res["error"] = _clip(data.get("error", data), 4000)
        return res
    budget = RESPONSE_CHAR_BUDGET
    if "aggregations" in data:
        res["aggregations"] = _clip(data["aggregations"], budget // 2)
        budget -= len(json.dumps(res["aggregations"], default=str))
    if "hits" in data:
        hits = data["hits"].get("hits", [])
        res["total_hits"] = data["hits"].get("total")
        res["took_ms"] = data.get("took")
        res["timed_out"] = data.get("timed_out")
        res["hits"], omitted = _compact_hits(hits, max(budget, 5000))
        if omitted:
            res["hits_omitted_from_view"] = omitted
            res["note"] += f" {omitted} more stored hits: use get_query_result('{qid}', offset=...)."
    for k in ("count", "columns", "values", "_index", "_id", "found", "_source"):
        if k in data:
            res[k] = _clip(data[k], budget)
    return res


def _run(kind: str, method: str, path: str, params: dict[str, Any] | None, body: Any,
         purpose: str, hypothesis_id: str | None, index: str | None) -> dict[str, Any]:
    case = active_case()
    client = client_for()
    try:
        qid, resp = case.run_query(client, kind=kind, method=method, path=path, params=params,
                                   body=body, purpose=purpose, hypothesis_id=hypothesis_id, index=index)
    finally:
        client.close()
    return _present(qid, resp.status, resp.data)


def _log_view(case: Case, tool: str, details: dict[str, Any]) -> None:
    case.log("agent.tool", AGENT_ACTOR, {"tool": tool, **details})


# ====================================================================== connection
@mcp.tool()
def connection_status() -> dict[str, Any]:
    """Show the active case, endpoint, identity and whether the credential is write-capable.
    (Read-only is always enforced by the harness regardless.)"""
    case = active_case()
    profile = get_profile()
    client = client_for(profile)
    try:
        qid, resp = case.run_query(client, kind="authenticate", method="GET", path="/_security/_authenticate",
                                   params=None, body=None, purpose="connection_status: identify credential",
                                   hypothesis_id=None, index=None)
        pqid, presp = case.run_query(client, kind="privilege_check", method="POST", path=PRIV_CHECK_PATH,
                                     params=None, body=PRIV_CHECK_BODY,
                                     purpose="connection_status: check for write-capable privileges",
                                     hypothesis_id=None, index=None)
        priv = parse_privileges(presp.status, presp.data)
    finally:
        client.close()
    who = resp.data if resp.status == 200 else {"error": resp.data}
    return {"case": case.name, "endpoint": profile.url, "mode": profile.mode, "query_ids": [qid, pqid],
            "identity": {k: who.get(k) for k in ("username", "roles", "authentication_type",
                                                  "authentication_realm", "api_key") if k in who},
            "privilege_check": priv, "read_only_enforced_by_harness": True}


# ====================================================================== discovery
@mcp.tool()
def list_indices(pattern: str = "*", purpose: str = "discover available indices") -> dict[str, Any]:
    """List indices/data streams matching a pattern with doc counts and sizes."""
    path = f"/_cat/indices/{es_quote_index(pattern)}"
    return _run("cat_indices", "GET", path,
                {"format": "json", "h": "index,health,status,docs.count,store.size,creation.date.string",
                 "s": "index", "expand_wildcards": "open"}, None, purpose, None, pattern)


@mcp.tool()
def list_fields(index: str, name_filter: str = "", purpose: str = "discover field names/types") -> dict[str, Any]:
    """List fields and their types for an index pattern (via _field_caps). Optionally filter names by substring."""
    res = _run("field_caps", "GET", f"/{es_quote_index(index)}/_field_caps",
               {"fields": "*", "ignore_unavailable": "true"}, None, purpose, None, index)
    case = active_case()
    ev = case.load_evidence(res["query_id"])["response"]["body"]
    fields = ev.get("fields", {}) if isinstance(ev, dict) else {}
    flt = name_filter.lower()
    listing = {f: sorted(t.keys()) for f, t in sorted(fields.items())
               if not f.startswith("_") and (not flt or flt in f.lower())}
    names = list(listing)
    shown = {k: listing[k] for k in names[:800]}
    return {"query_id": res["query_id"], "http_status": res["http_status"], "field_count": len(names),
            "fields": shown, "truncated": len(names) > 800}


# ====================================================================== querying
@mcp.tool()
def search(index: str, purpose: str, query: dict[str, Any] | None = None, size: int = 50,
           sort: list[Any] | None = None, source_fields: list[str] | None = None,
           aggs: dict[str, Any] | None = None, time_field: str | None = None,
           start: str | None = None, end: str | None = None, search_after: list[Any] | None = None,
           extra: dict[str, Any] | None = None, hypothesis_id: str | None = None) -> dict[str, Any]:
    """Run a read-only Query DSL search.

    - query: Query DSL object (e.g. {"bool": {"filter": [...]}}). Omit for match_all.
    - time_field/start/end: optional convenience range filter (ISO-8601 or date math, e.g. "now-24h").
    - size: hits to return (capped by profile max_size). Use aggs with size=0 for counts/top-N.
    - sort / search_after: for deterministic paging through large results.
    - extra: other read-only body keys (highlight, collapse, fields, runtime_mappings, track_total_hits...).
    - purpose: REQUIRED — why this query is run (audited). hypothesis_id: link to a hypothesis.
    """
    profile = get_profile()
    size = max(0, min(int(size), profile.max_size))
    body: dict[str, Any] = {"size": size, "track_total_hits": True}
    q = query or {"match_all": {}}
    if time_field and (start or end):
        rng = {k: v for k, v in (("gte", start), ("lte", end)) if v}
        q = {"bool": {"must": [q], "filter": [{"range": {time_field: rng}}]}}
    body["query"] = q
    if sort:
        body["sort"] = sort
    if source_fields is not None:
        body["_source"] = source_fields
    if aggs:
        body["aggs"] = aggs
    if search_after:
        body["search_after"] = search_after
    if extra:
        bad = set(extra) - SEARCH_BODY_KEYS
        if bad:
            raise ReadOnlyViolation(f"extra key(s) {sorted(bad)} not permitted")
        body.update(extra)
        body["size"] = max(0, min(int(body.get("size", size)), profile.max_size))
    return _run("search", "POST", f"/{es_quote_index(index)}/_search",
                {"ignore_unavailable": "true"}, body, purpose, hypothesis_id, index)


@mcp.tool()
def count(index: str, purpose: str, query: dict[str, Any] | None = None,
          hypothesis_id: str | None = None) -> dict[str, Any]:
    """Exact count of documents matching a Query DSL query."""
    body = {"query": query} if query else None
    return _run("count", "POST", f"/{es_quote_index(index)}/_count",
                {"ignore_unavailable": "true"}, body, purpose, hypothesis_id, index)


@mcp.tool()
def esql(query: str, purpose: str, hypothesis_id: str | None = None) -> dict[str, Any]:
    """Run an ES|QL query (read-only by design). Must start with FROM/ROW/SHOW/TS.
    Example: FROM logs-* | WHERE host.name == "dc01" | STATS c = COUNT(*) BY event.code | SORT c DESC | LIMIT 20"""
    return _run("esql", "POST", "/_query", {"format": "json"}, {"query": query},
                purpose, hypothesis_id, None)


@mcp.tool()
def get_document(index: str, doc_id: str, purpose: str, hypothesis_id: str | None = None) -> dict[str, Any]:
    """Fetch a single document by concrete index name and _id."""
    return _run("get", "GET", f"/{es_quote_index(index)}/_doc/{es_quote_id(doc_id)}", None, None,
                purpose, hypothesis_id, index)


@mcp.tool()
def get_query_result(query_id: str, offset: int = 0, limit: int = 25) -> dict[str, Any]:
    """Page through the stored (hash-verified) evidence of an earlier query without re-querying Elastic."""
    case = active_case()
    ev = case.load_evidence(query_id)
    body = ev["response"]["body"]
    limit = max(1, min(int(limit), 200))
    out: dict[str, Any] = {"query_id": query_id, "request": ev["request"]}
    if isinstance(body, dict) and "hits" in body:
        hits = body["hits"].get("hits", [])
        page, omitted = _compact_hits(hits[offset:offset + limit], RESPONSE_CHAR_BUDGET)
        out.update(total_stored=len(hits), offset=offset, hits=page,
                   next_offset=offset + len(page) if offset + len(page) < len(hits) else None)
    elif isinstance(body, dict) and "values" in body:
        out.update(columns=body.get("columns"), total_rows=len(body["values"]),
                   rows=body["values"][offset:offset + limit])
    else:
        out["body"] = _clip(body, RESPONSE_CHAR_BUDGET)
    _log_view(case, "get_query_result", {"query_id": query_id, "offset": offset, "limit": limit})
    return out


@mcp.tool()
def list_queries(limit: int = 50, hypothesis_id: str | None = None) -> dict[str, Any]:
    """List recent audited queries (id, time, purpose, summary)."""
    case = active_case()
    qs = list(case.state()["queries"].values())
    if hypothesis_id:
        qs = [q for q in qs if q.get("hypothesis_id") == hypothesis_id]
    qs = qs[-max(1, min(int(limit), 500)):]
    _log_view(case, "list_queries", {"limit": limit, "hypothesis_id": hypothesis_id})
    return {"queries": [{k: q.get(k) for k in ("query_id", "ts", "kind", "index", "purpose", "hypothesis_id",
                                                 "status", "result_summary")} for q in qs]}


# ====================================================================== hypotheses & findings
@mcp.tool()
def propose_hypothesis(statement: str, rationale: str, test_plan: str) -> dict[str, Any]:
    """Propose a testable hypothesis. It stays 'proposed' until a HUMAN approves it with the CLI
    (eh review / eh approve). Include what evidence would SUPPORT and what would REFUTE it in test_plan."""
    case = active_case()
    hid = case.propose_hypothesis(statement, rationale, test_plan)
    return {"hypothesis_id": hid, "status": "proposed",
            "next": "Ask the human to review it: `eh review` (or `eh approve " + hid + "`)."}


@mcp.tool()
def list_hypotheses(status: str | None = None) -> dict[str, Any]:
    """List hypotheses and their status (proposed / approved / rejected / closed + outcome)."""
    case = active_case()
    hs = list(case.state()["hypotheses"].values())
    if status:
        hs = [h for h in hs if h["status"] == status]
    _log_view(case, "list_hypotheses", {"status": status})
    return {"hypotheses": [{k: h[k] for k in ("hypothesis_id", "statement", "status", "outcome",
                                               "test_plan")} | {"human_notes": [e["note"] for e in h["history"]
                                                                                  if e.get("note")]}
                           for h in hs]}


@mcp.tool()
def record_finding(hypothesis_id: str, statement: str, evidence: list[dict[str, Any]],
                   confidence: str = "medium") -> dict[str, Any]:
    """Record a finding against an APPROVED hypothesis. Every finding must cite log evidence; the
    harness verifies each citation against stored, hash-checked results and copies values verbatim.

    evidence items (one or more):
      {"kind": "document",    "query_id": "Q-000012", "index": "<concrete _index>", "id": "<_id>",
                              "fields": ["host.name", "event.code", "user.name"]}
      {"kind": "aggregation", "query_id": "Q-000013", "path": "by_host.buckets", "keys": ["dc01"]}
      {"kind": "count",       "query_id": "Q-000014"}
      {"kind": "esql_rows",   "query_id": "Q-000015", "rows": [0, 3], "columns": ["host.name", "c"]}
    Keep the statement strictly to what the cited values show. confidence: low|medium|high.
    """
    case = active_case()
    f = case.record_finding(hypothesis_id, statement, evidence, confidence)
    return {"finding_id": f["finding_id"], "status": "proposed (awaiting human confirmation)",
            "verified_evidence": f["evidence"]}


@mcp.tool()
def list_findings(hypothesis_id: str | None = None) -> dict[str, Any]:
    """List findings with status (proposed / confirmed / rejected) and their verified evidence."""
    case = active_case()
    fs = list(case.state()["findings"].values())
    if hypothesis_id:
        fs = [f for f in fs if f["hypothesis_id"] == hypothesis_id]
    _log_view(case, "list_findings", {"hypothesis_id": hypothesis_id})
    return {"findings": [{k: f[k] for k in ("finding_id", "hypothesis_id", "statement", "confidence",
                                             "status", "evidence")} for f in fs]}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
