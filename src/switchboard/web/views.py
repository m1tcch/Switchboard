"""Admin views: dashboard, approvals, query history and detail, groups tree, findings, audit, export."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .. import metrics
from ..engine import rerun_advice
from ..cases import HYPOTHESIS_STATUSES
from ..util import NotFound, SwitchboardError, utcnow
from . import charts

ACTOR = "admin"
STATUS_KEYS = ["succeeded", "failed", "refused", "pending_approval", "queued", "running", "cancelled"]
QUERY_COLS = ("id", "status", "connection", "tool", "language", "query_text", "purpose", "group_id", "batch_id",
              "time_from", "time_to", "approval_state", "approved_by", "refusal_check", "error", "http_calls",
              "row_count", "bytes", "est_tokens", "duration_ms", "evidence_sha256", "created_at", "started_at",
              "finished_at")


class Views:
    def __init__(self, web):
        self.w = web
        self.s = web.s
        self.repo = web.repo

    def _queries(self, case_id: str, status=None, connection=None, group_id=None, text=None, limit=500) -> list[dict]:
        sql = ("SELECT q.*, cn.name AS connection, cn.platform AS platform FROM query q "
               "LEFT JOIN connection cn ON cn.id=q.connection_id WHERE q.case_id=?")
        args: list = [case_id]
        for col, val in (("q.status", status), ("cn.name", connection), ("q.group_id", group_id)):
            if val:
                sql += f" AND {col}=?"
                args.append(val)
        if text:
            sql += " AND (q.query_text LIKE ? OR q.purpose LIKE ?)"
            args += [f"%{text}%", f"%{text}%"]
        sql += " ORDER BY q.created_at DESC, q.id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in self.s.db.conn.execute(sql, tuple(args))]

    # ------------------------------------------------------------------ dashboard
    RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
    COST_PARTS = {"results read": "#257de0", "calls written": "#f47230", "context re-reads": "#00b894"}

    async def dashboard(self, request: Request) -> Response:
        p = request.query_params
        case_id = p.get("case") or None
        if case_id:
            self.repo.get_case(case_id)
        rng = p.get("range") if p.get("range") in self.RANGES else None
        since = p.get("since") or None
        if rng and not since:
            since = (datetime.now(timezone.utc) - self.RANGES[rng]).strftime("%Y-%m-%dT%H:%M:%SZ")
        filt = {"case_id": case_id, "connection": p.get("connection") or None, "group_id": p.get("group") or None,
                "since": since, "until": p.get("until") or None}
        s = metrics.summary(self.s.db, **filt)
        t = s["tokens"]
        keys = [k for k in STATUS_KEYS if any(k in b for b in s["over_time"])]
        outcome = ["succeeded", "failed", "refused"]
        cost_rows = lambda items, name: [(name(r), {"results read": r["in_cost_usd"], "calls written": r["out_cost_usd"],
                                                    "context re-reads": r["context_cost_usd"]}) for r in items]
        cases = self.repo.list_cases()
        return self.w.render(request, "dashboard.html", {
            "s": s, "f": filt, "range": rng, "cases": cases, "ranges": list(self.RANGES),
            "chart_time": charts.stacked_time(s["over_time"], keys),
            "chart_outcome": charts.stacked_bar([(r["platform"] or "?", r) for r in s["by_platform"]], outcome,
                                                "Outcome by platform"),
            "chart_volume": charts.bar([(r["connection"] if case_id else f"{r['connection']} · {r['case_id']}", r["rows"])
                                        for r in s["by_connection"]], "Rows returned by connection"),
            "chart_model": charts.stacked_bar(cost_rows(t["by_model"], lambda r: r["model"]), list(self.COST_PARTS),
                                              "Estimated cost by model", self.COST_PARTS, money=True),
            "chart_agent": charts.stacked_bar(
                cost_rows(t["per_agent"], lambda r: f"{r['label'] or 'key ' + str(r['agent_key_id'])} ({r['case_id']})"),
                list(self.COST_PARTS), "Estimated cost by agent key", self.COST_PARTS, money=True),
            "chart_cumulative": charts.line([(b["bucket"], b["total_usd"]) for b in t["cumulative"]],
                                            "Cumulative estimated cost", money=True),
            "cost_colors": self.COST_PARTS,
            **self._attention(case_id, cases)})

    def _attention(self, case_id: str | None, cases: list[dict]) -> dict:
        """What needs the analyst now, plus a per-case overview, for the homepage."""
        scope = [c for c in cases if not case_id or c["id"] == case_id]
        db = self.s.db.conn
        pending = {c["id"]: len(self.s.engine.pending(c["id"])) for c in scope}
        reauth = [dict(r) for r in db.execute(
            "SELECT case_id, name, platform, status, status_detail FROM connection WHERE status!='ok'"
            + (" AND case_id=?" if case_id else "") + " ORDER BY case_id, name", (case_id,) if case_id else ())]
        failed = []
        for c in scope:
            recent = self._queries(c["id"], "failed", limit=20)
            failed += [dict(q, case_id=c["id"]) for q in self._with_advice(c["id"], recent) if q.get("can_rerun")]
        failed.sort(key=lambda q: q["created_at"] or "", reverse=True)
        proposed = db.execute("SELECT COUNT(*) FROM finding WHERE status='proposed'"
                              + (" AND case_id=?" if case_id else ""), (case_id,) if case_id else ()).fetchone()[0]
        overview = []
        for c in scope:
            r = db.execute("SELECT COUNT(*), SUM(status='succeeded'), SUM(status='failed'), SUM(status='refused'), "
                           "MAX(created_at) FROM query WHERE case_id=?", (c["id"],)).fetchone()
            conns = db.execute("SELECT COUNT(*), SUM(status!='ok') FROM connection WHERE case_id=?", (c["id"],)).fetchone()
            overview.append({"case": c, "queries": r[0], "succeeded": r[1] or 0, "failed": r[2] or 0,
                             "refused": r[3] or 0, "last": r[4], "connections": conns[0], "reauth": conns[1] or 0,
                             "pending": pending[c["id"]]})
        recent = db.execute("SELECT q.id, q.case_id, q.status, q.purpose, q.created_at, q.duration_ms, q.row_count, "
                            "cn.name AS connection FROM query q LEFT JOIN connection cn ON cn.id=q.connection_id"
                            + (" WHERE q.case_id=?" if case_id else "") + " ORDER BY q.created_at DESC LIMIT 12",
                            (case_id,) if case_id else ()).fetchall()
        return {"pending": sum(pending.values()), "reauth": reauth, "rerunnable": failed[:10],
                "rerunnable_total": len(failed), "proposed": proposed, "overview": overview,
                "recent": [dict(r) for r in recent],
                "active_cases": sum(1 for c in scope if c["status"] == "open")}

    async def activity(self, request: Request) -> Response:
        case_id = request.query_params.get("case")
        if case_id:
            self.repo.get_case(case_id)
            log = self.s.auditor.for_case(case_id)
        else:
            log = self.s.auditor.server()
        return JSONResponse({"records": log.read_all(verify=False)[-50:][::-1]})

    # ------------------------------------------------------------------ approvals
    def _pending_by_batch(self, cid: str) -> tuple[dict, dict]:
        batches: dict = {}
        for q in self.s.engine.pending(cid):
            batches.setdefault(q["batch_id"], []).append(q)
        purposes = {r[0]: r[1] for r in self.s.db.conn.execute("SELECT id, purpose FROM batch WHERE case_id=?", (cid,))}
        return batches, purposes

    async def approvals(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        batches, purposes = self._pending_by_batch(cid)
        return self.w.render(request, "approvals.html", {"case": self.repo.get_case(cid), "batches": batches,
                                                         "purposes": purposes})

    async def inbox(self, request: Request) -> Response:
        items = []
        for case in self.repo.list_cases():
            if case["status"] != "open":
                continue
            batches, purposes = self._pending_by_batch(case["id"])
            if batches:
                items.append({"case": case, "batches": batches, "purposes": purposes})
        return self.w.render(request, "inbox.html", {"cases": items})

    async def decide(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        self.repo.get_case(cid)
        action = form.get("action")
        ids = [i for i in form.getlist("ids") if i]
        note = (form.get("note") or "").strip()
        if action == "approve_all":
            # only the queries that were on the page: an agent may have queued more since it was drawn
            shown = set(form.getlist("ids"))
            ids = [q["id"] for q in self.s.engine.pending(cid) if q["id"] in shown]
            if ids:
                self.s.engine.approve(cid, ids, ACTOR)
        elif action in ("approve", "reject"):
            if not ids:
                raise SwitchboardError("Select at least one query.")
            (self.s.engine.approve(cid, ids, ACTOR) if action == "approve"
             else self.s.engine.reject(cid, ids, ACTOR, note))
        elif action in ("approve_batch", "reject_batch"):
            self.s.engine.decide_batch(cid, form.get("batch_id") or "", action == "approve_batch", ACTOR, note)
        else:
            raise SwitchboardError("Unknown action.")
        nxt = form.get("next") or ""
        local = nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt
        return RedirectResponse(nxt if local else f"/cases/{cid}/approvals", 303)

    # ------------------------------------------------------------------ queries
    def _with_advice(self, cid: str, queries: list[dict]) -> list[dict]:
        conns = {c["id"]: c for c in self.repo.list_connections(cid)}
        reruns: dict[str, list] = {}
        for orig, new in self.s.db.conn.execute("SELECT rerun_of, id FROM query WHERE case_id=? AND rerun_of IS NOT NULL "
                                              "ORDER BY id", (cid,)):
            reruns.setdefault(orig, []).append(new)
        for q in queries:
            if q["status"] in ("failed", "refused"):
                q["can_rerun"], q["rerun_why"] = rerun_advice(q, conns.get(q["connection_id"]), reruns.get(q["id"]))
        return queries

    async def queries(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        p = request.query_params
        f = {k: p.get(k) or None for k in ("status", "connection", "group", "text")}
        return self.w.render(request, "queries.html", {
            "case": self.repo.get_case(cid), "f": f, "statuses": STATUS_KEYS + ["checking"],
            "connections": self.repo.list_connections(cid), "groups": self.repo.list_groups(cid),
            "queries": self._with_advice(cid, self._queries(cid, f["status"], f["connection"], f["group"], f["text"]))})

    async def rerun(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        if "qid" in request.path_params:
            new = self.s.engine.rerun(cid, request.path_params["qid"], ACTOR)
            return RedirectResponse(f"/cases/{cid}/queries/{new}", 303)
        ids = [i for i in form.getlist("ids") if i]
        if not ids:
            raise SwitchboardError("Select at least one query to rerun.")
        for qid in ids:
            self.s.engine.rerun(cid, qid, ACTOR)
        return RedirectResponse(f"/cases/{cid}/queries", 303)

    def _query_row(self, cid: str, qid: str) -> dict:
        rows = [q for q in self._queries(cid, limit=1_000_000) if q["id"] == qid]
        if not rows:
            raise NotFound(f"No query {qid!r} in this case.")
        return rows[0]

    async def query(self, request: Request) -> Response:
        cid, qid = request.path_params["cid"], request.path_params["qid"]
        q = self._with_advice(cid, [self._query_row(cid, qid)])[0]
        trail = [r for r in self.s.auditor.for_case(cid).read_all(verify=False)
                 if (r.get("details") or {}).get("query_id") == qid
                 or qid in ((r.get("details") or {}).get("query_ids") or [])]
        view = self.s.engine.query_view(cid, qid, 0, 50)
        return self.w.render(request, "query.html", {
            "case": self.repo.get_case(cid), "q": q, "view": view, "trail": trail,
            "options_json": q["options_json"] or "{}"})

    async def evidence(self, request: Request) -> Response:
        cid, qid = request.path_params["cid"], request.path_params["qid"]
        q = self._query_row(cid, qid)
        if not q["evidence_sha256"]:
            raise NotFound("This query has no stored evidence.")
        path = self.s.evidence.path(cid, q["evidence_sha256"])
        self.s.evidence.load(cid, q["evidence_sha256"])  # re-hash check before serving
        return Response(path.read_bytes(), media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="{cid}-{qid}-{q["evidence_sha256"][:12]}.json"'})

    # ------------------------------------------------------------------ groups
    def _tree(self, cid: str) -> list[dict]:
        groups = {g["id"]: {**g, "children": [], "queries": [], "findings": [], "notes": []}
                  for g in self.repo.list_groups(cid)}
        root = {"children": [], "queries": [], "findings": [], "notes": []}
        for g in groups.values():
            (groups.get(g["parent_id"]) or root)["children"].append(g)
        for q in reversed(self._queries(cid, limit=1_000_000)):
            (groups.get(q["group_id"]) or root)["queries"].append(q)
        for f in self.repo.list_findings(cid):
            (groups.get(f["group_id"]) or root)["findings"].append(f)
        for n in self.repo.list_notes(cid):
            (groups.get(n["group_id"]) or root)["notes"].append(n)
        return root

    async def groups(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        return self.w.render(request, "groups.html", {"case": self.repo.get_case(cid), "tree": self._tree(cid),
                                                      "all_groups": self.repo.list_groups(cid),
                                                      "hyp_statuses": HYPOTHESIS_STATUSES})

    async def group_action(self, request: Request, form) -> Response:
        cid, gid = request.path_params["cid"], request.path_params["gid"]
        action = form.get("action")
        if action == "rename":
            self.repo.update_group(cid, gid, ACTOR, name=(form.get("name") or "").strip() or None,
                                   description=form.get("description"))
        elif action == "move":
            self.repo.update_group(cid, gid, ACTOR, parent_id=form.get("parent_id") or None)
        elif action == "merge":
            self.repo.merge_groups(cid, gid, form.get("into") or "", ACTOR)
        elif action == "status":
            self.repo.update_group(cid, gid, ACTOR, status=form.get("status"))
        else:
            raise SwitchboardError("Unknown action.")
        return RedirectResponse(f"/cases/{cid}/groups", 303)

    async def move_query(self, request: Request, form) -> Response:
        cid, qid = request.path_params["cid"], request.path_params["qid"]
        self.repo.move_query(cid, qid, form.get("group_id") or None, ACTOR)
        return RedirectResponse(f"/cases/{cid}/groups", 303)

    # ------------------------------------------------------------------ findings
    async def findings(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        return self.w.render(request, "findings.html", {"case": self.repo.get_case(cid),
                                                        "findings": self.repo.list_findings(cid),
                                                        "groups": {g["id"]: g for g in self.repo.list_groups(cid)}})

    async def review(self, request: Request, form) -> Response:
        cid, fid = request.path_params["cid"], request.path_params["fid"]
        self.repo.review_finding(cid, fid, form.get("decision") or "", (form.get("note") or "").strip(), ACTOR)
        return RedirectResponse(f"/cases/{cid}/findings", 303)

    # ------------------------------------------------------------------ audit & export
    async def audit(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        log = self.s.auditor.for_case(cid)
        result = log.verify()
        records = log.read_all(verify=False)[-200:][::-1]
        return self.w.render(request, "audit.html", {"case": self.repo.get_case(cid), "v": result, "records": records,
                                                     "server_v": self.s.auditor.server().verify()})

    async def export(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        case = self.repo.get_case(cid)
        log = self.s.auditor.for_case(cid)
        self.repo.audit(cid, "case.exported", ACTOR, {})  # first, so the exported log and head hash include it
        v = log.verify()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            if log.path.exists():
                z.write(log.path, "audit.jsonl")
            qs = self._queries(cid, limit=10_000_000)
            out = io.StringIO()
            wr = csv.DictWriter(out, fieldnames=QUERY_COLS, extrasaction="ignore")
            wr.writeheader()
            wr.writerows(qs)
            z.writestr("queries.csv", out.getvalue())
            z.writestr("findings.json", json.dumps(self.repo.list_findings(cid), indent=2, default=str))
            z.writestr("notes.json", json.dumps(self.repo.list_notes(cid), indent=2, default=str))
            z.writestr("groups.json", json.dumps(self.repo.list_groups(cid), indent=2, default=str))
            for sha in sorted({q["evidence_sha256"] for q in qs if q["evidence_sha256"]}):
                z.write(self.s.evidence.path(cid, sha), f"evidence/{sha}.json")
            z.writestr("head.json", json.dumps({"case": case, "exported_at": utcnow(), "audit_ok": v["ok"],
                                                "records": v["records"], "head_hash": v["head_hash"],
                                                "problems": v["problems"]}, indent=2, default=str))
        return Response(buf.getvalue(), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="switchboard-{cid}.zip"'})

    def routes(self) -> list:
        p = self.w.page
        return [
            Route("/", p(self.dashboard), methods=["GET"]),
            Route("/api/activity", p(self.activity), methods=["GET"]),
            Route("/approvals", p(self.inbox), methods=["GET"]),
            Route("/cases/{cid}/approvals", p(self.approvals), methods=["GET"]),
            Route("/cases/{cid}/approvals", p(self.decide, True), methods=["POST"]),
            Route("/cases/{cid}/queries", p(self.queries), methods=["GET"]),
            Route("/cases/{cid}/history", lambda r: RedirectResponse(f"/cases/{r.path_params['cid']}/queries", 303)),
            Route("/cases/{cid}/queries/rerun", p(self.rerun, True), methods=["POST"]),
            Route("/cases/{cid}/queries/{qid}", p(self.query), methods=["GET"]),
            Route("/cases/{cid}/queries/{qid}/rerun", p(self.rerun, True), methods=["POST"]),
            Route("/cases/{cid}/queries/{qid}/evidence", p(self.evidence), methods=["GET"]),
            Route("/cases/{cid}/queries/{qid}/move", p(self.move_query, True), methods=["POST"]),
            Route("/cases/{cid}/groups", p(self.groups), methods=["GET"]),
            Route("/cases/{cid}/groups/{gid}", p(self.group_action, True), methods=["POST"]),
            Route("/cases/{cid}/findings", p(self.findings), methods=["GET"]),
            Route("/cases/{cid}/findings/{fid}/review", p(self.review, True), methods=["POST"]),
            Route("/cases/{cid}/audit", p(self.audit), methods=["GET"]),
            Route("/cases/{cid}/export", p(self.export), methods=["GET"]),
        ]
