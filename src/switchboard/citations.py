"""Citation checks: every cited value must exist, unchanged, in stored evidence of this case.

Ported from SentinelHarness `verify_citations` / `values_match`.
"""

from __future__ import annotations

import json
from typing import Any

from .evidence import EvidenceError
from .util import Refused


def _norm(v):
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        s = v.strip()
        try:
            return float(s)
        except ValueError:
            return s
    return json.dumps(v, sort_keys=True)


def values_match(actual, expected) -> bool:
    return actual == expected or _norm(actual) == _norm(expected)


def verify(repo, case_id: str, citations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not citations:
        raise Refused("citation", "a finding must cite at least one evidence row")
    errors: list[str] = []
    verified: list[dict[str, Any]] = []
    for i, c in enumerate(citations):
        qid, row, fields = c.get("query_id"), c.get("row"), c.get("fields") or {}
        label = f"citation[{i}] ({qid} row {row})"
        q = repo.db.conn.execute(
            "SELECT q.status, q.evidence_sha256, q.query_text, cn.name AS connection FROM query q "
            "LEFT JOIN connection cn ON cn.id = q.connection_id WHERE q.case_id=? AND q.id=?",
            (case_id, qid)).fetchone()
        if q is None:
            errors.append(f"{label}: no such query in this case")
            continue
        if q["status"] != "succeeded" or not q["evidence_sha256"]:
            errors.append(f"{label}: query status is {q['status']}; only succeeded queries can be cited")
            continue
        try:
            doc = repo.evidence.load(case_id, q["evidence_sha256"])
        except EvidenceError as e:
            errors.append(f"{label}: {e}")
            continue
        rows = doc.get("rows") or []
        if not isinstance(row, int) or isinstance(row, bool) or not (0 <= row < len(rows)):
            errors.append(f"{label}: row index out of range (0..{len(rows) - 1})")
            continue
        if not fields:
            errors.append(f"{label}: must quote at least one field value from the row")
            continue
        actual = rows[row]
        bad = False
        for col, expected in fields.items():
            if col not in actual:
                errors.append(f"{label}: column '{col}' not in evidence")
                bad = True
            elif not values_match(actual[col], expected):
                errors.append(f"{label}: {col} is {json.dumps(actual[col], default=str)[:200]}, "
                              f"not {json.dumps(expected, default=str)[:200]}")
                bad = True
        if not bad:
            verified.append({"query_id": qid, "row": row, "fields": fields,
                             "evidence_sha256": q["evidence_sha256"], "connection": q["connection"],
                             "query_text": q["query_text"]})
    if errors:
        raise Refused("citation", "citation verification failed: " + "; ".join(errors))
    return verified
