"""Markdown investigation report generated purely from the audit log + evidence."""

from __future__ import annotations

import json

from .case import Investigation


def _v(v) -> str:
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s.replace("|", "\\|").replace("\n", " ")[:300]


def build_report(inv: Investigation) -> str:
    st = inv.state()
    ok, problems = inv.verify()
    entries = inv.audit.entries()
    out: list[str] = []
    w = out.append
    w(f"# Investigation {st.case_id}: {st.title}\n")
    w(f"- Tenant: `{inv.tenant.name}` ({inv.tenant.tenant_id})")
    w(f"- Audit entries: {len(entries)}; queries completed: {st.queries}; refusals: {st.refusals}")
    w(f"- Evidence items: {len(st.evidence)}")
    w(f"- Integrity check: {'PASS' if ok else 'FAIL'}")
    for p in problems:
        w(f"  - {p}")
    if entries:
        w(f"- Audit chain head: `{entries[-1]['hash']}` (seq {entries[-1]['seq']})")
    w("")

    w("## Hypotheses\n")
    if not st.hypotheses:
        w("_None._\n")
    for h in st.hypotheses.values():
        w(f"### {h.id} [{h.status}{' - ' + h.verdict if h.verdict else ''}]\n")
        w(f"**Statement:** {h.statement}\n")
        if h.rationale:
            w(f"**Rationale:** {h.rationale}\n")
        if h.analyst_note:
            w(f"**Analyst note:** {h.analyst_note}\n")
        if h.conclusion_summary:
            w(f"**Conclusion ({h.verdict}):** {h.conclusion_summary}\n")
            w(f"Supporting findings: {', '.join(h.conclusion_findings) or 'none'}\n")
        fs = [f for f in st.findings.values() if f.hypothesis_id == h.id]
        for f in fs:
            w(f"#### {f.id} (analyst review: {f.review})\n")
            w(f"{f.statement}\n")
            if f.review_note:
                w(f"_Review note: {f.review_note}_\n")
            for c in f.citations:
                w(f"- **{c['evidence_id']} row {c['row']}** — source `{c.get('source')}`, "
                  f"rows sha256 `{c['rows_sha256'][:16]}…`")
                for k, v in c["fields"].items():
                    w(f"  - `{k}` = `{_v(v)}`")
                if c.get("query"):
                    w("  ```kql")
                    for line in str(c["query"]).splitlines():
                        w(f"  {line}")
                    w("  ```")
            w("")

    w("## Evidence index\n")
    w("| Evidence | Kind | Source | Rows | Retrieved (seq) | SHA-256 |")
    w("|---|---|---|---|---|---|")
    for eid, rec in st.evidence.items():
        w(f"| {eid} | {rec.get('kind')} | {_v(rec.get('source'))} | {rec.get('row_count')} | "
          f"{rec.get('request_seq')} | `{rec.get('rows_sha256', '')[:16]}…` |")
    w("")

    w("## Activity timeline\n")
    w("| Seq | Time (UTC) | Channel | Actor | Event | Detail |")
    w("|---|---|---|---|---|---|")
    for e in entries:
        if e["event"] in ("http.request", "evidence.read", "status.read", "auth.whoami"):
            continue
        d = e["data"]
        detail = (d.get("purpose") or d.get("statement") or d.get("text") or d.get("reason")
                  or d.get("note") or d.get("id") or d.get("hypothesis_id") or "")
        actor = (e.get("actor") or {}).get("upn") or e.get("os_user")
        w(f"| {e['seq']} | {e['ts']} | {e['channel']} | {_v(actor)} | {e['event']} | {_v(detail)} |")
    return "\n".join(out) + "\n"
