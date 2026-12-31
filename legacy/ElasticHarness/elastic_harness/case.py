"""Case file: audited query execution, evidence store, hypotheses and evidence-backed findings.

Workflow (enforced here, not by convention):
  1. Agent (or human) runs queries -> each response is stored as an evidence file whose SHA-256 is
     written into the HMAC-chained audit log (query.executed).
  2. Agent PROPOSES hypotheses. Only a human holding the case approver passphrase can approve,
     reject or close them (the MCP server has no code path to do so).
  3. Agent can record a finding ONLY against an APPROVED hypothesis, and ONLY by citing specific
     evidence (query id + document / aggregation / count / ES|QL rows). The harness re-reads the
     stored evidence, verifies its hash, and copies the cited values VERBATIM into the finding.
     A citation to a document, field, bucket or row that is not in the stored evidence is rejected.
  4. A human confirms or rejects each finding. Reports show verbatim evidence next to every claim.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets as pysecrets
from pathlib import Path
from typing import Any

from . import secrets as vault
from .audit import AGENT_ACTOR, AuditLog, AuditTamperError
from .client import AuthError, ElasticClient, Response
from .config import HarnessError, harness_home
from .guard import ReadOnlyViolation

HYP_OUTCOMES = ("supported", "refuted", "inconclusive")
CONFIDENCE = ("low", "medium", "high")
MAX_EXTRACT_CHARS = 8000


class WorkflowError(HarnessError):
    pass


def _case_dir(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise HarnessError("Case name may contain letters, digits, '_', '.', '-' (max 64).")
    return harness_home() / "cases" / name


def _hash_passphrase(pw: str, salt: bytes) -> str:
    return hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def list_cases() -> list[str]:
    root = harness_home() / "cases"
    return sorted(p.name for p in root.iterdir() if (p / "audit.jsonl").exists()) if root.exists() else []


def _get_path(obj: Any, dotted: str) -> tuple[bool, Any]:
    """Resolve a dotted path in nested dicts, also accepting literal dotted keys (ECS flattening)."""
    if isinstance(obj, dict) and dotted in obj:
        return True, obj[dotted]
    parts = dotted.split(".")
    for i in range(len(parts), 0, -1):
        head = ".".join(parts[:i])
        if isinstance(obj, dict) and head in obj:
            if i == len(parts):
                return True, obj[head]
            return _get_path(obj[head], ".".join(parts[i:]))
    if isinstance(obj, list):
        vals = [v for ok, v in (_get_path(x, dotted) for x in obj) if ok]
        if vals:
            return True, vals
    return False, None


def _cap(value: Any) -> Any:
    s = json.dumps(value, ensure_ascii=False, default=str)
    if len(s) <= MAX_EXTRACT_CHARS:
        return value
    return {"_truncated": True, "_chars": len(s), "preview": s[:MAX_EXTRACT_CHARS]}


class Case:
    def __init__(self, name: str):
        self.name = name
        self.dir = _case_dir(name)
        self.evidence_dir = self.dir / "evidence"
        self.reports_dir = self.dir / "reports"
        if not (self.dir / "audit.jsonl").exists():
            raise HarnessError(f"Case '{name}' does not exist. A human must run: eh init-case {name}")
        key = vault.get_audit_key(name)
        if not key:
            raise HarnessError(f"Audit key for case '{name}' not found in the credential vault.")
        self.audit = AuditLog(self.dir / "audit.jsonl", key)

    # ------------------------------------------------------------------ lifecycle
    @classmethod
    def init(cls, name: str, approver_passphrase: str, actor: str, description: str = "") -> "Case":
        d = _case_dir(name)
        if (d / "audit.jsonl").exists():
            raise HarnessError(f"Case '{name}' already exists.")
        if len(approver_passphrase) < 8:
            raise HarnessError("Approver passphrase must be at least 8 characters.")
        (d / "evidence").mkdir(parents=True, exist_ok=True)
        (d / "reports").mkdir(parents=True, exist_ok=True)
        key = pysecrets.token_bytes(32)
        vault.set_audit_key(name, key)
        salt = pysecrets.token_bytes(16)
        log = AuditLog(d / "audit.jsonl", key)
        log.append("case.initialized", actor, {
            "case": name, "description": description,
            "approver_verifier": {"alg": "scrypt", "n": 16384, "r": 8, "p": 1,
                                  "salt": salt.hex(), "hash": _hash_passphrase(approver_passphrase, salt)},
        })
        return cls(name)

    def log(self, action: str, actor: str, details: dict[str, Any]) -> dict[str, Any]:
        return self.audit.append(action, actor, details)

    # ------------------------------------------------------------------ state (replayed from audit)
    def records(self) -> list[dict[str, Any]]:
        return self.audit.read_all(verify=True)

    @staticmethod
    def build_state(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        hyps: dict[str, dict[str, Any]] = {}
        finds: dict[str, dict[str, Any]] = {}
        queries: dict[str, dict[str, Any]] = {}
        for r in records:
            a, d = r["action"], r["details"]
            ev = {"action": a, "actor": r["actor"], "ts": r["ts"], "seq": r["seq"], "note": d.get("note")}
            if a == "query.executed":
                queries[d["query_id"]] = {**d, "ts": r["ts"], "seq": r["seq"], "actor": r["actor"]}
            elif a == "hypothesis.proposed":
                hyps[d["hypothesis_id"]] = {
                    "hypothesis_id": d["hypothesis_id"], "statement": d["statement"],
                    "rationale": d.get("rationale"), "test_plan": d.get("test_plan"),
                    "status": "proposed", "outcome": None, "proposed_by": r["actor"],
                    "proposed_at": r["ts"], "history": [ev]}
            elif a in ("hypothesis.approved", "hypothesis.rejected", "hypothesis.closed"):
                h = hyps[d["hypothesis_id"]]
                h["status"] = a.split(".")[1]
                if a == "hypothesis.closed":
                    h["outcome"] = d.get("outcome")
                h["history"].append(ev)
            elif a == "finding.recorded":
                finds[d["finding_id"]] = {**d, "status": "proposed", "recorded_by": r["actor"],
                                          "recorded_at": r["ts"], "history": [ev]}
            elif a in ("finding.confirmed", "finding.rejected"):
                f = finds[d["finding_id"]]
                f["status"] = a.split(".")[1]
                f["history"].append(ev)
        return {"hypotheses": hyps, "findings": finds, "queries": queries}

    def state(self) -> dict[str, dict[str, Any]]:
        return self.build_state(self.records())

    # ------------------------------------------------------------------ approver check
    def check_passphrase(self, passphrase: str) -> None:
        init = self.records()[0]
        v = init["details"]["approver_verifier"]
        got = _hash_passphrase(passphrase, bytes.fromhex(v["salt"]))
        if not hmac.compare_digest(got, v["hash"]):
            raise WorkflowError("Approver passphrase incorrect.")

    # ------------------------------------------------------------------ queries
    def run_query(self, client: ElasticClient, *, kind: str, method: str, path: str,
                  params: dict[str, Any] | None, body: Any, purpose: str,
                  hypothesis_id: str | None, index: str | None, actor: str = AGENT_ACTOR
                  ) -> tuple[str, Response]:
        purpose = (purpose or "").strip()
        if len(purpose) < 5:
            raise WorkflowError("A 'purpose' (why this query is being run) is required for every query.")
        if hypothesis_id and hypothesis_id not in self.state()["hypotheses"]:
            raise WorkflowError(f"Unknown hypothesis {hypothesis_id}.")
        req = {"kind": kind, "method": method, "path": path, "params": params, "body": body,
               "index": index, "purpose": purpose, "hypothesis_id": hypothesis_id,
               "profile": client.profile.name, "endpoint": client.profile.url, "mode": client.profile.mode}
        try:
            resp = client.request(method, path, params=params, body=body)
        except ReadOnlyViolation as e:
            self.log("query.denied", actor, {**req, "reason": str(e)})
            raise
        except (AuthError, HarnessError) as e:
            self.log("query.failed", actor, {**req, "error": str(e)})
            raise

        evidence = {
            "case": self.name,
            "request": {**req, "es_path": resp.path, "transport_url": resp.transport_url,
                        "user_agent": client.profile.user_agent},
            "response": {"status": resp.status, "elapsed_ms": resp.elapsed_ms, "body": resp.data},
        }
        raw = json.dumps(evidence, ensure_ascii=False, indent=1, default=str).encode("utf-8")
        sha = hashlib.sha256(raw).hexdigest()
        tmp = self.evidence_dir / f".pending-{pysecrets.token_hex(8)}.json"
        tmp.write_bytes(raw)

        def details(seq: int) -> dict[str, Any]:
            qid = f"Q-{seq:06d}"
            return {**req, "query_id": qid, "status": resp.status, "elapsed_ms": resp.elapsed_ms,
                    "result_summary": _summarize(resp.data), "evidence_file": f"evidence/{qid}.json",
                    "evidence_sha256": sha}

        def move(seq: int, det: dict[str, Any]) -> None:
            os.replace(tmp, self.dir / det["evidence_file"])

        try:
            rec = self.audit.append("query.executed", actor, details, pre_commit=move)
        finally:
            if tmp.exists():
                tmp.unlink()
        return rec["details"]["query_id"], resp

    def load_evidence(self, query_id: str, queries: dict[str, Any] | None = None) -> dict[str, Any]:
        queries = queries if queries is not None else self.state()["queries"]
        q = queries.get(query_id)
        if not q:
            raise WorkflowError(f"Unknown query id {query_id}.")
        p = self.dir / q["evidence_file"]
        if not p.exists():
            raise AuditTamperError(f"Evidence file for {query_id} is missing.")
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != q["evidence_sha256"]:
            raise AuditTamperError(f"Evidence file for {query_id} does not match its audited SHA-256.")
        return json.loads(raw)

    # ------------------------------------------------------------------ hypotheses
    def propose_hypothesis(self, statement: str, rationale: str, test_plan: str,
                           actor: str = AGENT_ACTOR) -> str:
        if len(statement.strip()) < 10:
            raise WorkflowError("Hypothesis statement is too short.")
        rec = self.audit.append("hypothesis.proposed", actor, lambda seq: {
            "hypothesis_id": f"H-{seq:06d}", "statement": statement.strip(),
            "rationale": rationale.strip(), "test_plan": test_plan.strip()})
        return rec["details"]["hypothesis_id"]

    def _transition(self, kind: str, obj_id: str, action: str, allowed_from: tuple[str, ...],
                    actor: str, passphrase: str, extra: dict[str, Any]) -> dict[str, Any]:
        if not actor.startswith("human:"):
            raise WorkflowError("Only a human can approve, reject, close or confirm.")
        self.check_passphrase(passphrase)
        key = "hypotheses" if kind == "hypothesis" else "findings"
        id_field = "hypothesis_id" if kind == "hypothesis" else "finding_id"

        def validate(records: list[dict[str, Any]]) -> None:
            st = self.build_state(records)[key]
            if obj_id not in st:
                raise WorkflowError(f"Unknown {kind} {obj_id}.")
            if st[obj_id]["status"] not in allowed_from:
                raise WorkflowError(f"{obj_id} is '{st[obj_id]['status']}'; cannot {action}.")

        return self.audit.append(f"{kind}.{action}", actor, {id_field: obj_id, **extra}, validate=validate)

    def approve_hypothesis(self, hid: str, note: str, actor: str, passphrase: str) -> dict[str, Any]:
        return self._transition("hypothesis", hid, "approved", ("proposed",), actor, passphrase, {"note": note})

    def reject_hypothesis(self, hid: str, note: str, actor: str, passphrase: str) -> dict[str, Any]:
        return self._transition("hypothesis", hid, "rejected", ("proposed",), actor, passphrase, {"note": note})

    def close_hypothesis(self, hid: str, outcome: str, note: str, actor: str, passphrase: str) -> dict[str, Any]:
        if outcome not in HYP_OUTCOMES:
            raise WorkflowError(f"outcome must be one of {HYP_OUTCOMES}")
        return self._transition("hypothesis", hid, "closed", ("approved",), actor, passphrase,
                                {"outcome": outcome, "note": note})

    # ------------------------------------------------------------------ findings
    def record_finding(self, hypothesis_id: str, statement: str, evidence: list[dict[str, Any]],
                       confidence: str = "medium", actor: str = AGENT_ACTOR) -> dict[str, Any]:
        if confidence not in CONFIDENCE:
            raise WorkflowError(f"confidence must be one of {CONFIDENCE}")
        if len(statement.strip()) < 10:
            raise WorkflowError("Finding statement is too short.")
        if not evidence:
            raise WorkflowError("A finding must cite at least one piece of log evidence.")
        st = self.state()
        h = st["hypotheses"].get(hypothesis_id)
        if not h:
            raise WorkflowError(f"Unknown hypothesis {hypothesis_id}.")
        if h["status"] != "approved":
            raise WorkflowError(f"Hypothesis {hypothesis_id} is '{h['status']}'. Findings can only be "
                                "recorded against a hypothesis a human has APPROVED (and not yet closed).")
        resolved = [self._resolve(c, st["queries"]) for c in evidence]

        def validate(records: list[dict[str, Any]]) -> None:
            hh = self.build_state(records)["hypotheses"].get(hypothesis_id)
            if not hh or hh["status"] != "approved":
                raise WorkflowError(f"Hypothesis {hypothesis_id} is no longer approved.")

        rec = self.audit.append("finding.recorded", actor, lambda seq: {
            "finding_id": f"F-{seq:06d}", "hypothesis_id": hypothesis_id, "statement": statement.strip(),
            "confidence": confidence, "evidence": resolved}, validate=validate)
        return rec["details"]

    def confirm_finding(self, fid: str, note: str, actor: str, passphrase: str) -> dict[str, Any]:
        return self._transition("finding", fid, "confirmed", ("proposed",), actor, passphrase, {"note": note})

    def reject_finding(self, fid: str, note: str, actor: str, passphrase: str) -> dict[str, Any]:
        return self._transition("finding", fid, "rejected", ("proposed",), actor, passphrase, {"note": note})

    def _resolve(self, c: dict[str, Any], queries: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(c, dict) or "query_id" not in c:
            raise WorkflowError("Each evidence item needs a 'query_id'.")
        qid = c["query_id"]
        q = queries.get(qid)
        if not q:
            raise WorkflowError(f"Evidence cites unknown query {qid}.")
        if q["status"] != 200:
            raise WorkflowError(f"Query {qid} returned HTTP {q['status']}; it cannot be cited as evidence.")
        body = self.load_evidence(qid, queries)["response"]["body"]
        kind = c.get("kind")
        out: dict[str, Any] = {"kind": kind, "query_id": qid, "query_ts": q["ts"],
                               "evidence_sha256": q["evidence_sha256"], "query_purpose": q["purpose"],
                               "request": {"method": q["method"], "path": q["path"], "body": q["body"]}}
        if kind == "document":
            out["extracted"] = self._extract_doc(qid, body, c)
        elif kind == "aggregation":
            path = c.get("path") or ""
            ok, val = _get_path(body.get("aggregations", {}), path)
            if not ok:
                raise WorkflowError(f"Aggregation path '{path}' not found in {qid}.")
            keys = c.get("keys")
            if keys is not None:
                if not isinstance(val, list):
                    raise WorkflowError("'keys' can only filter a bucket list (path should end in .buckets).")
                want = {str(k) for k in keys}
                sel = [b for b in val if str(b.get("key")) in want or str(b.get("key_as_string")) in want]
                missing = want - {str(b.get("key")) for b in sel} - {str(b.get("key_as_string")) for b in sel}
                if missing:
                    raise WorkflowError(f"Bucket key(s) {sorted(missing)} not present at '{path}' in {qid}.")
                val = sel
            out["extracted"] = {"path": path, "value": _cap(val)}
        elif kind == "count":
            if "count" in body:
                out["extracted"] = {"count": body["count"]}
            else:
                tot = body.get("hits", {}).get("total")
                if tot is None:
                    raise WorkflowError(f"{qid} has no count / hits.total.")
                out["extracted"] = {"total_hits": tot if isinstance(tot, dict) else {"value": tot, "relation": "eq"}}
        elif kind == "esql_rows":
            cols = [col["name"] for col in body.get("columns", [])]
            values = body.get("values", [])
            rows = c.get("rows") or []
            if not rows:
                raise WorkflowError("esql_rows evidence needs a non-empty 'rows' list of row indexes.")
            want_cols = c.get("columns") or cols
            bad_cols = set(want_cols) - set(cols)
            if bad_cols:
                raise WorkflowError(f"Column(s) {sorted(bad_cols)} not in ES|QL result {qid}.")
            picked = []
            for i in rows:
                if not isinstance(i, int) or not (0 <= i < len(values)):
                    raise WorkflowError(f"Row {i} out of range for {qid} ({len(values)} rows).")
                row = dict(zip(cols, values[i]))
                picked.append({"row": i, "values": {k: row[k] for k in want_cols}})
            out["extracted"] = _cap(picked)
        else:
            raise WorkflowError("Evidence 'kind' must be one of: document, aggregation, count, esql_rows.")
        return out

    @staticmethod
    def _extract_doc(qid: str, body: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
        index, doc_id = c.get("index"), c.get("id")
        if not index or not doc_id:
            raise WorkflowError("document evidence needs 'index' and 'id'.")
        hit = None
        if "_id" in body and "hits" not in body:          # get_document response
            if body.get("found") and body.get("_id") == doc_id and body.get("_index") == index:
                hit = body
        else:
            for h in body.get("hits", {}).get("hits", []):
                if h.get("_id") == doc_id and h.get("_index") == index:
                    hit = h
                    break
        if hit is None:
            raise WorkflowError(f"Document {index}/{doc_id} is not in the stored results of {qid}.")
        fields = c.get("fields") or []
        if not fields:
            raise WorkflowError("document evidence needs a non-empty 'fields' list (the values that "
                                "support the statement).")
        values: dict[str, Any] = {}
        for f in fields:
            ok, v = _get_path(hit.get("_source", {}), f)
            if not ok:
                ok, v = _get_path(hit.get("fields", {}), f)
            if not ok:
                raise WorkflowError(f"Field '{f}' is not present in document {index}/{doc_id} ({qid}).")
            values[f] = _cap(v)
        return {"index": index, "id": doc_id, "fields": values}

    # ------------------------------------------------------------------ verification
    def verify(self) -> dict[str, Any]:
        records = self.records()          # raises on chain/HMAC failure
        st = self.build_state(records)
        problems = []
        for qid in st["queries"]:
            try:
                self.load_evidence(qid, st["queries"])
            except AuditTamperError as e:
                problems.append(str(e))
        return {"records": len(records), "head_hash": records[-1]["hash"] if records else None,
                "queries": len(st["queries"]), "evidence_problems": problems, "ok": not problems}


def _summarize(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    s: dict[str, Any] = {}
    if "hits" in data and isinstance(data["hits"], dict):
        s["total_hits"] = data["hits"].get("total")
        s["returned"] = len(data["hits"].get("hits", []))
    if "count" in data:
        s["count"] = data["count"]
    if "values" in data and "columns" in data:
        s["esql_rows"] = len(data["values"])
    if "aggregations" in data:
        s["aggregations"] = sorted(data["aggregations"].keys())
    if "error" in data:
        err = data["error"]
        s["error"] = err.get("reason") if isinstance(err, dict) else str(err)[:500]
    if "timed_out" in data:
        s["timed_out"] = data["timed_out"]
    return s
