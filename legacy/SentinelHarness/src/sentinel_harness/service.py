"""Investigation service: the only code path through which data is queried.

Every operation writes, in order: a `*.requested` audit entry (before any
network I/O), one `http.request` entry per HTTP call (from the gateway), an
`evidence.created` entry with the SHA-256 of the stored result, and a
`*.completed` / `*.failed` / `*.refused` entry.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from .auth import ARM, GRAPH, LOG_ANALYTICS, AuthError, Identity, TokenProvider
from .case import CaseError, Investigation
from .config import Policy
from .gateway import GatewayHTTPError, GatewayRefused, ReadOnlyGateway
from .kql_guard import KqlRejected, check_kql, check_timespan

SENTINEL_API_VERSION = "2024-03-01"
MAX_PAGES = 10
MAX_CELL_CHARS = 2000
SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class HarnessError(Exception):
    pass


def _flatten_arm(item: dict) -> dict:
    row = {"name": item.get("name"), "kind": item.get("kind")} if "kind" in item else {"name": item.get("name")}
    row.update(item.get("properties") or {})
    return row


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return cols


def _truncate_cell(v: Any) -> Any:
    if isinstance(v, str) and len(v) > MAX_CELL_CHARS:
        return v[:MAX_CELL_CHARS] + f"...[truncated {len(v) - MAX_CELL_CHARS} chars]"
    if isinstance(v, (dict, list)):
        s = json.dumps(v, default=str)
        if len(s) > MAX_CELL_CHARS:
            return s[:MAX_CELL_CHARS] + f"...[truncated {len(s) - MAX_CELL_CHARS} chars]"
    return v


class InvestigationService:
    def __init__(self, inv: Investigation, policy: Policy, tokens: TokenProvider | None = None,
                 gateway: ReadOnlyGateway | None = None):
        self.inv = inv
        self.policy = policy
        self.tokens = tokens or TokenProvider(
            inv.home, inv.tenant, policy.strict_token_scopes,
            warn=lambda w: self.inv.audit.append("auth.scope_warning", {"warning": w}),
        )
        self.identity: Identity | None = None
        self.gateway = gateway or ReadOnlyGateway(
            self._token, self._audit_http, timeout=policy.http_timeout
        )

    # ------------------------------------------------------------- plumbing
    def _token(self, resource: str):
        tok, ident = self.tokens.token(resource)
        self.identity = ident
        return tok, ident

    def _actor(self) -> dict | None:
        return self.identity.to_dict() if self.identity else None

    def _audit_http(self, event: str, data: dict) -> None:
        self.inv.audit.append(event, data, self._actor())

    def log(self, event: str, data: dict) -> dict:
        return self.inv.audit.append(event, data, self._actor())

    def whoami(self) -> dict:
        errors = []
        for res in (GRAPH, LOG_ANALYTICS, ARM):
            try:
                _, ident = self._token(res)
                self.log("auth.whoami", {"resource": res, "identity": ident.to_dict()})
                return ident.to_dict()
            except AuthError as exc:
                errors.append(f"{res}: {exc}")
        raise HarnessError("Not authenticated:\n" + "\n".join(errors))

    def _check_hypothesis(self, hypothesis_id: str | None) -> None:
        if hypothesis_id:
            self.inv.require_approved(hypothesis_id)
        elif self.policy.require_approved_hypothesis_for_queries:
            raise CaseError("Policy requires every query to reference an APPROVED hypothesis.")

    def _run(self, kind: str, request: dict, purpose: str, hypothesis_id: str | None,
             fetch) -> dict:
        """Common audited execution wrapper. `fetch()` returns (source_label, list[row dict])."""
        base = {"kind": kind, "purpose": purpose, "hypothesis_id": hypothesis_id, **request}
        if not purpose or not purpose.strip():
            self.log(f"{kind}.refused", {**base, "reason": "purpose is required"})
            raise HarnessError("A purpose is required for every query (what are you trying to establish?)")
        try:
            self._check_hypothesis(hypothesis_id)
            if "query" in request:
                check_kql(request["query"])
            if request.get("timespan"):
                check_timespan(request["timespan"])
        except (CaseError, KqlRejected) as exc:
            self.log(f"{kind}.refused", {**base, "reason": str(exc)})
            raise HarnessError(str(exc)) from exc

        req_entry = self.log(f"{kind}.requested", base)
        try:
            source, rows = fetch()
        except (GatewayRefused, GatewayHTTPError, AuthError) as exc:
            self.log(f"{kind}.failed", {**base, "request_seq": req_entry["seq"], "error": str(exc)[:4000]})
            raise HarnessError(str(exc)) from exc
        except Exception as exc:  # unexpected
            self.log(f"{kind}.failed", {**base, "request_seq": req_entry["seq"], "error": repr(exc)[:4000]})
            raise

        columns = _columns(rows)
        eid = self.inv.evidence.next_id()
        saved = self.inv.evidence.save(
            eid,
            {
                "source": source,
                "kind": kind,
                **request,
                "purpose": purpose,
                "hypothesis_id": hypothesis_id,
                "request_seq": req_entry["seq"],
                "retrieved_by": self._actor(),
                "retrieved_at": req_entry["ts"],
            },
            columns,
            rows,
        )
        self.log("evidence.created", {**saved, "source": source, "kind": kind,
                                       "request_seq": req_entry["seq"], **request})
        self.log(f"{kind}.completed", {**base, "request_seq": req_entry["seq"], **saved})
        return self._preview(eid, columns, rows)

    def _preview(self, eid: str, columns: list[str], rows: list[dict], offset: int = 0,
                 limit: int | None = None) -> dict:
        limit = self.policy.max_rows_returned if limit is None else min(limit, 1000)
        page = rows[offset: offset + limit]
        return {
            "evidence_id": eid,
            "row_count": len(rows),
            "columns": columns,
            "rows": [
                {"_row": offset + i, **{k: _truncate_cell(v) for k, v in r.items()}}
                for i, r in enumerate(page)
            ],
            "returned": f"rows {offset}..{offset + len(page) - 1}" if page else "none",
            "more_rows": offset + len(page) < len(rows),
            "cite_as": f"{{'evidence_id': '{eid}', 'row': <_row>, 'fields': {{<column>: <exact value>}}}}",
        }

    # ------------------------------------------------------------- queries
    def run_hunting_query(self, query: str, purpose: str, hypothesis_id: str | None = None,
                          timespan: str | None = None) -> dict:
        def fetch():
            body = {"Query": query}
            if timespan:
                body["Timespan"] = timespan
            res = self.gateway.request("POST", f"{GRAPH}/v1.0/security/runHuntingQuery", json_body=body)
            return "defender.advanced_hunting", res.get("results", [])

        return self._run("hunting", {"query": query, "timespan": timespan}, purpose, hypothesis_id, fetch)

    def run_log_analytics_query(self, query: str, purpose: str, workspace: str | None = None,
                                timespan: str | None = None, hypothesis_id: str | None = None) -> dict:
        ws = self.inv.tenant.workspace(workspace)
        timespan = timespan or self.policy.default_timespan

        def fetch():
            res = self.gateway.request(
                "POST", f"{LOG_ANALYTICS}/v1/workspaces/{ws.workspace_id}/query",
                json_body={"query": query, "timespan": timespan},
            )
            if res.get("error"):
                # partial results: keep going but record it
                self.log("loganalytics.partial_error", {"error": res["error"]})
            tables = res.get("tables") or []
            if not tables:
                return f"loganalytics:{ws.name}", []
            t = tables[0]
            cols = [c["name"] for c in t.get("columns", [])]
            return f"loganalytics:{ws.name}", [dict(zip(cols, r)) for r in t.get("rows", [])]

        return self._run("loganalytics",
                         {"query": query, "timespan": timespan, "workspace": ws.name,
                          "workspace_id": ws.workspace_id},
                         purpose, hypothesis_id, fetch)

    # ------------------------------------------------------------- incidents
    def _paged(self, method: str, url: str, params: dict | None, key: str = "value",
               json_body: dict | None = None, limit: int = 1000) -> list[dict]:
        items: list[dict] = []
        pages = 0
        while url and pages < MAX_PAGES and len(items) < limit:
            res = self.gateway.request(method, url, params=params, json_body=json_body)
            items.extend(res.get(key, []))
            url = res.get("@odata.nextLink") or res.get("nextLink")
            params = None  # nextLink already carries the query string
            pages += 1
        return items[:limit]

    def _sentinel_base(self, workspace: str | None) -> str:
        ws = self.inv.tenant.workspace(workspace)
        if not ws.has_arm:
            raise HarnessError(
                f"Workspace '{ws.name}' has no subscription_id/resource_group/workspace_name; "
                "Sentinel incidents need them."
            )
        return (
            f"{ARM}/subscriptions/{ws.subscription_id}/resourceGroups/{ws.resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{ws.workspace_name}"
            f"/providers/Microsoft.SecurityInsights/incidents"
        )

    def list_incidents(self, purpose: str, source: str = "sentinel", filter: str | None = None,
                       top: int = 50, workspace: str | None = None,
                       hypothesis_id: str | None = None) -> dict:
        top = max(1, min(int(top), 1000))
        if source == "sentinel":
            base = self._sentinel_base(workspace)

            def fetch():
                params = {"api-version": SENTINEL_API_VERSION, "$top": str(min(top, 200)),
                          "$orderby": "properties/createdTimeUtc desc"}
                if filter:
                    params["$filter"] = filter
                items = self._paged("GET", base, params, limit=top)
                return f"sentinel.incidents:{workspace or 'default'}", [_flatten_arm(i) for i in items]
        elif source == "defender":
            def fetch():
                params = {"$top": str(min(top, 50))}
                if filter:
                    params["$filter"] = filter
                items = self._paged("GET", f"{GRAPH}/v1.0/security/incidents", params, limit=top)
                return "defender.incidents", items
        else:
            raise HarnessError("source must be 'sentinel' or 'defender'")
        return self._run("incidents.list", {"source": source, "filter": filter, "top": top,
                                            "workspace": workspace}, purpose, hypothesis_id, fetch)

    def get_incident(self, incident_id: str, purpose: str, source: str = "sentinel",
                     workspace: str | None = None, hypothesis_id: str | None = None) -> dict:
        if not SAFE_ID.match(incident_id):
            raise HarnessError("Invalid incident id")
        results: dict[str, Any] = {}
        if source == "sentinel":
            base = f"{self._sentinel_base(workspace)}/{quote(incident_id)}"
            p = {"api-version": SENTINEL_API_VERSION}
            parts = {
                "incident": lambda: [_flatten_arm(self.gateway.request("GET", base, params=p))],
                "alerts": lambda: [_flatten_arm(a) for a in self._paged("POST", f"{base}/alerts", p)],
                "entities": lambda: [_flatten_arm(e) for e in
                                     self.gateway.request("POST", f"{base}/entities", params=p).get("entities", [])],
                "comments": lambda: [_flatten_arm(c) for c in self._paged("GET", f"{base}/comments", p)],
            }
        elif source == "defender":
            url = f"{GRAPH}/v1.0/security/incidents/{quote(incident_id)}"
            cache: dict = {}

            def _inc():
                cache["inc"] = self.gateway.request("GET", url, params={"$expand": "alerts"})
                inc = dict(cache["inc"])
                inc.pop("alerts", None)
                return [inc]

            parts = {
                "incident": _inc,
                "alerts": lambda: cache.get("inc", {}).get("alerts", []),
            }
        else:
            raise HarnessError("source must be 'sentinel' or 'defender'")

        for part, getter in parts.items():
            results[part] = self._run(
                f"incident.{part}",
                {"source": source, "incident_id": incident_id, "workspace": workspace},
                purpose, hypothesis_id,
                lambda g=getter, pt=part: (f"{source}.incident.{pt}", g()),
            )
        return results

    # ------------------------------------------------------------- evidence
    def get_evidence(self, evidence_id: str, offset: int = 0, limit: int = 100,
                     columns: list[str] | None = None) -> dict:
        doc = self.inv.evidence.load(evidence_id)
        self.log("evidence.read", {"evidence_id": evidence_id, "offset": offset, "limit": limit,
                                   "columns": columns})
        rows = doc["rows"]
        if columns:
            rows = [{k: r.get(k) for k in columns} for r in rows]
        out = self._preview(evidence_id, columns or doc["columns"], rows, max(0, offset), limit)
        out.update({"source": doc.get("source"), "query": doc.get("query"),
                    "timespan": doc.get("timespan"), "retrieved_at": doc.get("retrieved_at"),
                    "rows_sha256": doc["rows_sha256"]})
        return out
