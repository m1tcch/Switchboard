"""Elastic read-only allow-list (ported verbatim from ElasticHarness guard.py).

Every HTTP request the harness sends to Elasticsearch (directly, or wrapped in the Kibana Console
proxy) passes through `check_request`. It is an ALLOWLIST: anything not explicitly listed is denied,
so write/delete/admin APIs (_bulk, _update_by_query, _delete_by_query, PUT/DELETE of anything,
_reindex, snapshots, ILM, security mutations, ingest, scripts, ...) can never be sent.
"""

from __future__ import annotations

import re
from typing import Any

from ..util import Refused


class ReadOnlyViolation(Refused):
    def __init__(self, reason: str):
        super().__init__("guard", reason)


_IDX = r"(?!_)[A-Za-z0-9*,.:+\-]+"   # index / pattern segment; must not begin with '_' (system API)
_DOCID = r"[^/?#]+"

# (allowed methods, path regex, allowed query-string params)
_RULES: list[tuple[frozenset[str], re.Pattern[str], frozenset[str]]] = [
    (frozenset({"GET"}), re.compile(r"^/$"), frozenset()),
    (frozenset({"GET"}), re.compile(r"^/_security/_authenticate$"), frozenset()),
    (frozenset({"GET", "POST"}), re.compile(r"^/_security/user/_has_privileges$"), frozenset()),
    (frozenset({"GET"}), re.compile(rf"^/_cat/indices(/{_IDX})?$"),
     frozenset({"format", "h", "s", "bytes", "expand_wildcards", "health", "pri"})),
    (frozenset({"GET"}), re.compile(rf"^/_resolve/index/{_IDX}$"), frozenset({"expand_wildcards"})),
    (frozenset({"GET"}), re.compile(rf"^/_data_stream(/{_IDX})?$"), frozenset({"expand_wildcards"})),
    (frozenset({"GET", "POST"}), re.compile(rf"^(/{_IDX})?/_field_caps$"),
     frozenset({"fields", "ignore_unavailable", "allow_no_indices", "expand_wildcards", "include_unmapped"})),
    (frozenset({"GET", "POST"}), re.compile(rf"^(/{_IDX})?/_search$"),
     frozenset({"ignore_unavailable", "allow_no_indices", "expand_wildcards", "track_total_hits",
                "typed_keys", "rest_total_hits_as_int"})),
    (frozenset({"GET", "POST"}), re.compile(rf"^(/{_IDX})?/_count$"),
     frozenset({"ignore_unavailable", "allow_no_indices", "expand_wildcards"})),
    (frozenset({"GET"}), re.compile(rf"^/{_IDX}/_doc/{_DOCID}$"), frozenset({"_source", "routing"})),
    # EQL search is synchronous here: keep_on_completion / async ids are not allowed (see EQL_BODY_KEYS).
    (frozenset({"GET", "POST"}), re.compile(rf"^/{_IDX}/_eql/search$"),
     frozenset({"ignore_unavailable", "allow_no_indices", "expand_wildcards"})),
    # ES|QL has no data-modifying commands.
    (frozenset({"POST"}), re.compile(r"^/_query$"), frozenset({"format", "drop_null_columns"})),
]

# Search/count body keys that are permitted (all read-only).
SEARCH_BODY_KEYS = frozenset({
    "query", "aggs", "aggregations", "sort", "size", "from", "_source", "fields", "docvalue_fields",
    "search_after", "track_total_hits", "highlight", "collapse", "post_filter", "runtime_mappings",
    "timeout", "terminate_after", "min_score", "stored_fields",
})
COUNT_BODY_KEYS = frozenset({"query"})
ESQL_BODY_KEYS = frozenset({"query", "filter", "params", "locale", "columnar"})
EQL_BODY_KEYS = frozenset({"query", "filter", "size", "fetch_size", "fields", "timestamp_field",
                           "event_category_field", "tiebreaker_field", "result_position", "runtime_mappings",
                           "allow_partial_search_results", "allow_partial_sequence_results", "max_samples_per_key"})

# Endpoints used only by the human-driven login flow (never reachable from the agent tools).
AUTH_ONLY = {
    ("POST", "/_security/oauth2/token"),
    ("POST", "/internal/security/login"),
}


def _split(path: str) -> tuple[str, dict[str, str]]:
    if "?" in path:
        p, qs = path.split("?", 1)
    else:
        p, qs = path, ""
    params: dict[str, str] = {}
    for part in filter(None, qs.split("&")):
        k, _, v = part.partition("=")
        params[k] = v
    return p, params


def check_request(method: str, path: str, params: dict[str, Any] | None = None,
                  body: Any = None) -> None:
    """Raise ReadOnlyViolation unless (method, path, params, body) is on the read-only allowlist."""
    method = method.upper()
    p, qs_params = _split(path)
    all_params = {**qs_params, **{k: str(v) for k, v in (params or {}).items()}}
    if ".." in p or "//" in p or "%2e" in p.lower() or "\\" in p:
        raise ReadOnlyViolation(f"Suspicious path rejected: {p!r}")
    for methods, rx, allowed_params in _RULES:
        if rx.match(p):
            if method not in methods:
                raise ReadOnlyViolation(f"{method} {p} is not permitted (read-only harness).")
            extra = set(all_params) - allowed_params
            if extra:
                raise ReadOnlyViolation(f"Query parameter(s) {sorted(extra)} not permitted on {p}.")
            _check_body(p, body)
            return
    raise ReadOnlyViolation(f"{method} {p} is not on the read-only allowlist.")


def _check_body(path: str, body: Any) -> None:
    if body is None:
        return
    if not isinstance(body, dict):
        raise ReadOnlyViolation("Request body must be a JSON object.")
    if path.endswith("/_search"):
        allowed = SEARCH_BODY_KEYS
    elif path.endswith("/_count"):
        allowed = COUNT_BODY_KEYS
    elif path == "/_query":
        allowed = ESQL_BODY_KEYS
    elif path.endswith("/_eql/search"):
        allowed = EQL_BODY_KEYS
    else:
        return
    extra = set(body) - allowed
    if extra:
        raise ReadOnlyViolation(f"Body key(s) {sorted(extra)} not permitted on {path}.")
    if path == "/_query":
        _check_esql(str(body.get("query", "")))
    for key in ("aggs", "aggregations"):
        _check_aggs(body.get(key))


def _check_aggs(aggs: Any) -> None:
    # a global aggregation ignores the query, and with it the time range Switchboard injects
    for spec in (aggs or {}).values() if isinstance(aggs, dict) else ():
        if isinstance(spec, dict):
            if "global" in spec:
                raise ReadOnlyViolation("global aggregations are not allowed: they ignore the time range.")
            _check_aggs(spec.get("aggs"))
            _check_aggs(spec.get("aggregations"))


_ESQL_SOURCE_CMDS = ("from", "row", "show", "ts")


def _check_esql(q: str) -> None:
    first = q.strip().split(None, 1)[0].lower() if q.strip() else ""
    if first not in _ESQL_SOURCE_CMDS:
        raise ReadOnlyViolation("ES|QL query must start with FROM, ROW, SHOW or TS.")


def validate_index(index: str) -> str:
    if not re.fullmatch(_IDX, index or ""):
        raise ReadOnlyViolation(
            f"Invalid index/pattern {index!r}: use names/wildcards/commas only, not starting with '_'.")
    return index
