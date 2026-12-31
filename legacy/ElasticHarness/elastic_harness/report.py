"""Markdown case report: every claim is shown next to the verbatim log evidence that backs it."""

from __future__ import annotations

import json
from typing import Any

from .audit import utcnow
from .case import Case


def _j(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, indent=2, default=str)


def render_evidence(e: dict[str, Any]) -> str:
    lines = [f"- **{e['kind']}** from `{e['query_id']}` (run {e['query_ts']}, "
             f"evidence sha256 `{e['evidence_sha256'][:16]}…`)",
             f"  - Query purpose: {e.get('query_purpose')}",
             f"  - Request: `{e['request']['method']} {e['request']['path']}`"]
    x = e.get("extracted")
    if e["kind"] == "document":
        lines.append(f"  - Document `{x['index']}/{x['id']}` — verbatim field values:")
        for k, v in x["fields"].items():
            lines.append(f"    - `{k}` = `{json.dumps(v, ensure_ascii=False, default=str)}`")
    else:
        lines.append("  - Verbatim extracted values:")
        lines.append("```json")
        lines.append(_j(x))
        lines.append("```")
    return "\n".join(lines)


def build_report(case: Case) -> str:
    records = case.records()
    st = case.build_state(records)
    v = case.verify()
    out: list[str] = []
    out.append(f"# Investigation report — case `{case.name}`")
    out.append("")
    out.append(f"Generated {utcnow()} by the Elastic Harness from the HMAC-chained audit log.")
    out.append("")
    out.append(f"- Audit records: {v['records']} · head hash `{v['head_hash']}`")
    out.append(f"- Integrity check: {'PASS' if v['ok'] else 'FAIL — ' + '; '.join(v['evidence_problems'])}")
    out.append(f"- Queries executed: {v['queries']}")
    out.append("")
    out.append("> Only findings marked **CONFIRMED** have been accepted by a human reviewer. Each cites "
               "stored, hash-verified query results; values are copied verbatim from the logs. Absence of "
               "results reflects only the data queried, not the whole estate.")
    out.append("")

    hyps = st["hypotheses"]
    finds = st["findings"]
    out.append("## Hypotheses")
    out.append("")
    if not hyps:
        out.append("_None._")
    for h in hyps.values():
        status = h["status"].upper() + (f" ({h['outcome']})" if h.get("outcome") else "")
        out.append(f"### {h['hypothesis_id']} — {status}")
        out.append("")
        out.append(f"**Statement:** {h['statement']}")
        out.append("")
        if h.get("rationale"):
            out.append(f"**Rationale:** {h['rationale']}")
            out.append("")
        if h.get("test_plan"):
            out.append(f"**Test plan:** {h['test_plan']}")
            out.append("")
        out.append("History:")
        for e in h["history"]:
            note = f" — “{e['note']}”" if e.get("note") else ""
            out.append(f"- {e['ts']} `{e['action']}` by {e['actor']}{note}")
        out.append("")
        hf = [f for f in finds.values() if f["hypothesis_id"] == h["hypothesis_id"]]
        for f in hf:
            out.append(f"#### {f['finding_id']} — {f['status'].upper()} (confidence: {f['confidence']})")
            out.append("")
            out.append(f"**Finding:** {f['statement']}")
            out.append("")
            out.append("**Evidence:**")
            out.append("")
            for e in f["evidence"]:
                out.append(render_evidence(e))
            out.append("")
            for e in f["history"][1:]:
                note = f" — “{e['note']}”" if e.get("note") else ""
                out.append(f"- {e['ts']} `{e['action']}` by {e['actor']}{note}")
            out.append("")

    out.append("## Query log (appendix)")
    out.append("")
    out.append("| Query | Time (UTC) | Actor | Kind | Index | Status | Result | Purpose | Evidence sha256 |")
    out.append("|---|---|---|---|---|---|---|---|---|")
    for q in st["queries"].values():
        summ = json.dumps(q.get("result_summary", {}), default=str).replace("|", "\\|")
        purpose = (q.get("purpose") or "").replace("|", "\\|")
        out.append(f"| {q['query_id']} | {q['ts']} | {q['actor']} | {q['kind']} | {q.get('index') or ''} | "
                   f"{q['status']} | {summ} | {purpose} | `{q['evidence_sha256'][:16]}…` |")
    denied = [r for r in records if r["action"] in ("query.denied", "query.failed")]
    if denied:
        out.append("")
        out.append("## Denied / failed requests")
        out.append("")
        for r in denied:
            d = r["details"]
            out.append(f"- seq {r['seq']} {r['ts']} `{r['action']}` {d.get('method')} {d.get('path')} — "
                       f"{d.get('reason') or d.get('error')}")
    out.append("")
    return "\n".join(out)
