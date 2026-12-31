"""Static checks on KQL (ported verbatim from SentinelHarness kql_guard.py).

KQL queries are read-only by nature and the query APIs used here cannot run
control commands, but we still refuse, defence in depth:
  * control/management commands (statements starting with '.')
  * operators/plugins that reach outside the workspace (network / code execution)
"""

from __future__ import annotations

import re

from ..util import Refused

MAX_QUERY_CHARS = 30_000

BLOCKED_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bexternaldata\b", "externaldata (fetches external URLs)"),
    (r"\bexternal_table\s*\(", "external_table (reads external storage)"),
    (r"\bhttp_request(_post)?\b", "http_request plugin (outbound HTTP)"),
    (r"\bsql_request\b", "sql_request plugin (outbound SQL)"),
    (r"\bmysql_request\b", "mysql_request plugin"),
    (r"\bpostgresql_request\b", "postgresql_request plugin"),
    (r"\bcosmosdb_sql_request\b", "cosmosdb_sql_request plugin"),
    (r"\bazure_digital_twins_query_request\b", "azure_digital_twins_query_request plugin"),
    (r"\bai_\w+\s*\(", "AI plugins (outbound calls)"),
    (r"\bevaluate\s+(python|r)\s*\(", "python/R sandbox plugins (code execution)"),
    (r"\b(workspace|app|adx|arg|cluster|database)\s*\(", "cross-resource queries (outside this connection)"),
)


class KqlRejected(Refused):
    def __init__(self, reason: str):
        super().__init__("guard", reason)


def _strip_strings_and_comments(q: str) -> str:
    out = []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if q.startswith("//", i):
            j = q.find("\n", i)
            i = n if j == -1 else j
            continue
        if c in ("'", '"'):
            # handle verbatim @'..' and normal escaped strings
            verbatim = i > 0 and q[i - 1] == "@"
            j = i + 1
            while j < n:
                if not verbatim and q[j] == "\\":
                    j += 2
                    continue
                if q[j] == c:
                    if verbatim and j + 1 < n and q[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            out.append(" ''")
            i = j + 1
            continue
        if q.startswith("```", i):
            j = q.find("```", i + 3)
            i = n if j == -1 else j + 3
            out.append(" ''")
            continue
        out.append(c)
        i += 1
    return "".join(out)


def check_kql(query: str) -> str:
    """Return the (unchanged) query if acceptable, else raise KqlRejected."""
    if not query or not query.strip():
        raise KqlRejected("Empty query.")
    if len(query) > MAX_QUERY_CHARS:
        raise KqlRejected(f"Query longer than {MAX_QUERY_CHARS} characters.")
    code = _strip_strings_and_comments(query)
    for stmt in code.split(";"):
        if stmt.strip().startswith("."):
            raise KqlRejected("Control/management commands (statements starting with '.') are not allowed.")
    for line in code.splitlines():
        if re.match(r"^\s*\.[A-Za-z]", line):
            raise KqlRejected("Control/management commands (lines starting with '.') are not allowed.")
    lowered = code.lower()
    for pattern, label in BLOCKED_PATTERNS:
        if re.search(pattern, lowered):
            raise KqlRejected(f"Blocked operator: {label}.")
    return query


ISO_DURATION = re.compile(
    r"^P(?!$)(\d+Y)?(\d+M)?(\d+W)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+(\.\d+)?S)?)?$"
)
ISO_INTERVAL = re.compile(r"^\S+/\S+$")


def check_timespan(timespan: str) -> str:
    ts = timespan.strip()
    if ISO_DURATION.match(ts) or ISO_INTERVAL.match(ts):
        return ts
    raise KqlRejected(
        f"Invalid timespan '{timespan}'. Use ISO 8601, e.g. P7D, PT12H, or "
        "2026-12-01T00:00:00Z/2026-12-02T00:00:00Z."
    )
