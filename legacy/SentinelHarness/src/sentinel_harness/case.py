"""Investigation (case) state, rebuilt by replaying the audit log.

Workflow
  hypothesis:  proposed --(analyst)--> approved | rejected
               approved --(claude)--> conclusion_proposed --(analyst)--> concluded | approved
  finding:     recorded only against an APPROVED hypothesis, and only if every
               citation resolves to real rows/values in stored evidence.
               The analyst may then accept or dispute it.

Approval / review / conclusion-acceptance events are honoured ONLY when written
through the analyst CLI channel; the MCP server (Claude) cannot write them.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .audit import AuditLog, verify_chain
from .config import Tenant
from .evidence import EvidenceError, EvidenceStore

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ANALYST_ONLY_EVENTS = {
    "hypothesis.approved",
    "hypothesis.rejected",
    "finding.reviewed",
    "conclusion.accepted",
    "conclusion.rejected",
}
VERDICTS = {"supported", "refuted", "inconclusive"}


class CaseError(Exception):
    pass


@dataclass
class Hypothesis:
    id: str
    statement: str
    rationale: str
    status: str = "proposed"
    analyst_note: str = ""
    verdict: str | None = None
    conclusion_summary: str = ""
    conclusion_findings: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    hypothesis_id: str
    statement: str
    citations: list[dict]
    review: str = "unreviewed"  # unreviewed | accepted | disputed
    review_note: str = ""


@dataclass
class CaseState:
    case_id: str = ""
    title: str = ""
    tenant: dict | None = None
    hypotheses: dict[str, Hypothesis] = field(default_factory=dict)
    findings: dict[str, Finding] = field(default_factory=dict)
    evidence: dict[str, dict] = field(default_factory=dict)  # id -> evidence.created data
    queries: int = 0
    refusals: int = 0


def investigations_root(home: Path) -> Path:
    return home / "investigations"


def active_case_id(home: Path) -> str | None:
    p = investigations_root(home) / ".active"
    return p.read_text(encoding="utf-8").strip() if p.exists() else None


def set_active_case(home: Path, case_id: str) -> None:
    root = investigations_root(home)
    if not (root / case_id / "case.json").exists():
        raise CaseError(f"No investigation '{case_id}'")
    (root / ".active").write_text(case_id, encoding="utf-8")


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
    if actual == expected:
        return True
    return _norm(actual) == _norm(expected)


class Investigation:
    def __init__(self, home: Path, case_id: str, channel: str):
        if not CASE_ID_RE.match(case_id):
            raise CaseError(f"Invalid case id '{case_id}'")
        self.home = home
        self.case_id = case_id
        self.dir = investigations_root(home) / case_id
        if not (self.dir / "case.json").exists():
            raise CaseError(f"No investigation '{case_id}'. Run: sentinel-harness init")
        self.meta = json.loads((self.dir / "case.json").read_text(encoding="utf-8"))
        self.tenant = Tenant.from_dict(self.meta["tenant"])
        self.audit = AuditLog(self.dir / "audit.jsonl", channel=channel)
        self.evidence = EvidenceStore(self.dir / "evidence")

    # ---------------------------------------------------------------- creation
    @staticmethod
    def create(home: Path, case_id: str, title: str, tenant: Tenant) -> "Investigation":
        if not CASE_ID_RE.match(case_id):
            raise CaseError("Case id must be 1-64 chars of letters, digits, '.', '_' or '-'")
        d = investigations_root(home) / case_id
        if d.exists():
            raise CaseError(f"Investigation '{case_id}' already exists")
        (d / "evidence").mkdir(parents=True)
        meta = {"case_id": case_id, "title": title, "tenant": tenant.to_dict()}
        (d / "case.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        inv = Investigation(home, case_id, channel="cli")
        inv.audit.append("case.opened", meta)
        return inv

    # ---------------------------------------------------------------- state
    def state(self) -> CaseState:
        st = CaseState()
        for e in self.audit.entries():
            ev, d, ch = e["event"], e["data"], e["channel"]
            if ev in ANALYST_ONLY_EVENTS and ch != "cli":
                continue  # never honour approvals not made by the analyst channel
            if ev == "case.opened":
                st.case_id, st.title, st.tenant = d["case_id"], d["title"], d["tenant"]
            elif ev == "hypothesis.proposed":
                st.hypotheses[d["id"]] = Hypothesis(d["id"], d["statement"], d.get("rationale", ""))
            elif ev == "hypothesis.approved" and d["id"] in st.hypotheses:
                h = st.hypotheses[d["id"]]
                if h.status == "proposed":
                    h.status, h.analyst_note = "approved", d.get("note", "")
            elif ev == "hypothesis.rejected" and d["id"] in st.hypotheses:
                h = st.hypotheses[d["id"]]
                if h.status in ("proposed", "approved"):
                    h.status, h.analyst_note = "rejected", d.get("note", "")
            elif ev == "evidence.created":
                st.evidence[d["evidence_id"]] = d
            elif ev == "query.completed":
                st.queries += 1
            elif ev.endswith(".refused"):
                st.refusals += 1
            elif ev == "finding.recorded":
                st.findings[d["id"]] = Finding(d["id"], d["hypothesis_id"], d["statement"], d["citations"])
            elif ev == "finding.reviewed" and d["id"] in st.findings:
                f = st.findings[d["id"]]
                f.review, f.review_note = d["decision"], d.get("note", "")
            elif ev == "conclusion.proposed" and d["hypothesis_id"] in st.hypotheses:
                h = st.hypotheses[d["hypothesis_id"]]
                if h.status == "approved":
                    h.status = "conclusion_proposed"
                    h.verdict = d["verdict"]
                    h.conclusion_summary = d["summary"]
                    h.conclusion_findings = d["finding_ids"]
            elif ev == "conclusion.accepted" and d["hypothesis_id"] in st.hypotheses:
                h = st.hypotheses[d["hypothesis_id"]]
                if h.status == "conclusion_proposed":
                    h.status, h.analyst_note = "concluded", d.get("note", h.analyst_note)
            elif ev == "conclusion.rejected" and d["hypothesis_id"] in st.hypotheses:
                h = st.hypotheses[d["hypothesis_id"]]
                if h.status == "conclusion_proposed":
                    h.status, h.verdict = "approved", None
                    h.analyst_note = d.get("note", "")
        return st

    def _next_id(self, prefix: str, existing) -> str:
        nums = [int(k.split("-")[1]) for k in existing if k.split("-")[1].isdigit()]
        return f"{prefix}-{(max(nums) + 1) if nums else 1:03d}"

    # ---------------------------------------------------------------- hypotheses
    def propose_hypothesis(self, statement: str, rationale: str, actor: dict | None) -> str:
        if not statement.strip():
            raise CaseError("Hypothesis statement is required")
        st = self.state()
        hid = self._next_id("H", st.hypotheses)
        self.audit.append("hypothesis.proposed",
                          {"id": hid, "statement": statement, "rationale": rationale}, actor)
        return hid

    def require_approved(self, hypothesis_id: str) -> Hypothesis:
        st = self.state()
        h = st.hypotheses.get(hypothesis_id)
        if h is None:
            raise CaseError(f"Unknown hypothesis {hypothesis_id}")
        if h.status != "approved":
            raise CaseError(
                f"Hypothesis {hypothesis_id} is '{h.status}', not 'approved'. "
                "The analyst must approve it with: sentinel-harness approve " + hypothesis_id
            )
        return h

    def analyst_decide_hypothesis(self, hypothesis_id: str, approve: bool, note: str, actor) -> None:
        if self.audit.channel != "cli":
            raise CaseError("Only the analyst CLI may approve or reject hypotheses")
        h = self.state().hypotheses.get(hypothesis_id)
        if h is None:
            raise CaseError(f"Unknown hypothesis {hypothesis_id}")
        if approve and h.status != "proposed":
            raise CaseError(f"{hypothesis_id} is '{h.status}'; only 'proposed' can be approved")
        if not approve and h.status not in ("proposed", "approved"):
            raise CaseError(f"{hypothesis_id} is '{h.status}'; cannot reject")
        self.audit.append("hypothesis.approved" if approve else "hypothesis.rejected",
                          {"id": hypothesis_id, "note": note}, actor)

    # ---------------------------------------------------------------- findings
    def verify_citations(self, citations: list[dict]) -> list[dict]:
        """Check each citation against stored evidence. Returns enriched citations
        (with the full cited row and evidence hash) or raises CaseError."""
        if not citations:
            raise CaseError("A finding must cite at least one evidence row.")
        st = self.state()
        verified = []
        errors = []
        for i, c in enumerate(citations):
            eid = c.get("evidence_id")
            row = c.get("row")
            fields = c.get("fields") or {}
            label = f"citation[{i}] ({eid} row {row})"
            if eid not in st.evidence:
                errors.append(f"{label}: evidence id not produced by a logged query in this case")
                continue
            try:
                doc = self.evidence.load(eid)
            except EvidenceError as exc:
                errors.append(f"{label}: {exc}")
                continue
            if doc["rows_sha256"] != st.evidence[eid]["rows_sha256"]:
                errors.append(f"{label}: evidence hash differs from audit log")
                continue
            if not isinstance(row, int) or not (0 <= row < doc["row_count"]):
                errors.append(f"{label}: row index out of range (0..{doc['row_count'] - 1})")
                continue
            if not fields:
                errors.append(f"{label}: must quote at least one field value from the row")
                continue
            actual_row = doc["rows"][row]
            bad = False
            for col, expected in fields.items():
                if col not in actual_row:
                    errors.append(f"{label}: column '{col}' not in evidence")
                    bad = True
                elif not values_match(actual_row[col], expected):
                    errors.append(
                        f"{label}: {col} is {json.dumps(actual_row[col], default=str)[:200]}, "
                        f"not {json.dumps(expected, default=str)[:200]}"
                    )
                    bad = True
            if not bad:
                verified.append({
                    "evidence_id": eid,
                    "row": row,
                    "fields": fields,
                    "rows_sha256": doc["rows_sha256"],
                    "source": doc.get("source"),
                    "query": doc.get("query"),
                })
        if errors:
            raise CaseError("Citation verification failed:\n  - " + "\n  - ".join(errors))
        return verified

    def record_finding(self, hypothesis_id: str, statement: str, citations: list[dict], actor) -> str:
        if not statement.strip():
            raise CaseError("Finding statement is required")
        try:
            self.require_approved(hypothesis_id)
            verified = self.verify_citations(citations)
        except CaseError as exc:
            self.audit.append("finding.refused", {
                "hypothesis_id": hypothesis_id, "statement": statement,
                "citations": citations, "reason": str(exc)}, actor)
            raise
        fid = self._next_id("F", self.state().findings)
        self.audit.append("finding.recorded", {
            "id": fid, "hypothesis_id": hypothesis_id, "statement": statement,
            "citations": verified, "verification": "all cited values matched stored evidence"}, actor)
        return fid

    def analyst_review_finding(self, finding_id: str, decision: str, note: str, actor) -> None:
        if self.audit.channel != "cli":
            raise CaseError("Only the analyst CLI may review findings")
        if decision not in ("accepted", "disputed"):
            raise CaseError("decision must be 'accepted' or 'disputed'")
        if finding_id not in self.state().findings:
            raise CaseError(f"Unknown finding {finding_id}")
        self.audit.append("finding.reviewed", {"id": finding_id, "decision": decision, "note": note}, actor)

    # ---------------------------------------------------------------- conclusions
    def propose_conclusion(self, hypothesis_id: str, verdict: str, summary: str,
                           finding_ids: list[str], actor) -> None:
        if verdict not in VERDICTS:
            raise CaseError(f"verdict must be one of {sorted(VERDICTS)}")
        self.require_approved(hypothesis_id)
        st = self.state()
        for fid in finding_ids:
            f = st.findings.get(fid)
            if f is None or f.hypothesis_id != hypothesis_id:
                raise CaseError(f"{fid} is not a finding of {hypothesis_id}")
            if f.review == "disputed":
                raise CaseError(f"{fid} was disputed by the analyst and cannot support a conclusion")
        if verdict in ("supported", "refuted") and not finding_ids:
            raise CaseError(f"A '{verdict}' verdict must reference at least one evidence-backed finding")
        self.audit.append("conclusion.proposed", {
            "hypothesis_id": hypothesis_id, "verdict": verdict,
            "summary": summary, "finding_ids": finding_ids}, actor)

    def analyst_decide_conclusion(self, hypothesis_id: str, accept: bool, note: str, actor) -> None:
        if self.audit.channel != "cli":
            raise CaseError("Only the analyst CLI may accept conclusions")
        h = self.state().hypotheses.get(hypothesis_id)
        if h is None or h.status != "conclusion_proposed":
            raise CaseError(f"{hypothesis_id} has no pending conclusion")
        self.audit.append("conclusion.accepted" if accept else "conclusion.rejected",
                          {"hypothesis_id": hypothesis_id, "note": note}, actor)

    # ---------------------------------------------------------------- integrity
    def verify(self) -> tuple[bool, list[str]]:
        ok, problems = verify_chain(self.audit.path)
        st = self.state()
        for eid, rec in st.evidence.items():
            try:
                doc = self.evidence.load(eid)
                if doc["rows_sha256"] != rec["rows_sha256"]:
                    problems.append(f"{eid}: hash differs from audit log")
            except EvidenceError as exc:
                problems.append(str(exc))
        for eid in self.evidence.all_ids():
            if eid not in st.evidence:
                problems.append(f"{eid}: evidence file not recorded in audit log (planted?)")
        return (not problems), problems
