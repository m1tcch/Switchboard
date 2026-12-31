"""MCP server exposing the harness to Claude.

Claude gets ONLY read/query tools plus the ability to *propose* hypotheses and
conclusions and to record evidence-verified findings. There is deliberately no
tool to approve anything, sign in, change config, or touch the audit log.
"""

from __future__ import annotations

import functools
import inspect
import json
import traceback
from typing import Any

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP

from .case import CaseError, Investigation, active_case_id
from .config import ConfigError, load_config
from .service import HarnessError, InvestigationService

mcp = FastMCP(
    "sentinel-harness",
    instructions=(
        "Read-only, audited access to Microsoft Sentinel / Defender XDR advanced hunting, "
        "Sentinel incidents and Log Analytics for the analyst's ACTIVE investigation. "
        "Every call is logged. Workflow: propose_hypothesis -> wait for the analyst to approve "
        "(they run `sentinel-harness approve H-xxx` themselves) -> query with hypothesis_id -> "
        "record_finding citing exact evidence rows/values -> propose_conclusion. "
        "Never state a fact about the environment that is not backed by a cited evidence row."
    ),
)

_services: dict[str, InvestigationService] = {}


def _service() -> InvestigationService:
    cfg = load_config()
    case_id = active_case_id(cfg.home)
    if not case_id:
        raise HarnessError("No active investigation. The analyst must run: sentinel-harness init ...")
    svc = _services.get(case_id)
    if svc is None:
        inv = Investigation(cfg.home, case_id, channel="mcp")
        svc = InvestigationService(inv, cfg.policy)
        _services[case_id] = svc
    return svc


def _tool(fn):
    """Wrap a tool: JSON result, harness errors returned as text (and logged)."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs) -> str:
        try:
            return json.dumps(fn(*args, **kwargs), indent=1, default=str)
        except (HarnessError, CaseError, ConfigError) as exc:
            try:
                _service().log("tool.error", {"tool": fn.__name__, "args": kwargs, "error": str(exc)})
            except Exception:
                pass
            return f"ERROR: {exc}"
        except Exception as exc:
            try:
                _service().log("tool.exception", {"tool": fn.__name__, "args": kwargs,
                                                   "error": repr(exc), "trace": traceback.format_exc()[-4000:]})
            except Exception:
                pass
            return f"ERROR (unexpected): {exc!r}"

    # Tools always return text (JSON or an error message), whatever fn returns.
    sig = inspect.signature(fn)
    wrapper.__signature__ = sig.replace(return_annotation=str)
    wrapper.__annotations__ = {**fn.__annotations__, "return": str}
    return wrapper


@mcp.tool()
@_tool
def investigation_status() -> dict:
    """Show the active investigation: tenant, workspaces, signed-in analyst identity,
    hypotheses (with approval status), findings and evidence counts. Call this first."""
    svc = _service()
    st = svc.inv.state()
    try:
        who = svc.whoami()
    except HarnessError as exc:
        who = {"error": str(exc)}
    svc.log("status.read", {})
    return {
        "case_id": st.case_id,
        "title": st.title,
        "tenant": {"name": svc.inv.tenant.name, "tenant_id": svc.inv.tenant.tenant_id},
        "workspaces": {k: {"workspace_id": w.workspace_id, "sentinel_incidents": w.has_arm}
                       for k, w in svc.inv.tenant.workspaces.items()},
        "signed_in_as": who,
        "policy": {"require_approved_hypothesis_for_queries":
                   svc.policy.require_approved_hypothesis_for_queries,
                   "max_rows_returned": svc.policy.max_rows_returned,
                   "default_timespan": svc.policy.default_timespan},
        "hypotheses": [vars(h) for h in st.hypotheses.values()],
        "findings": [vars(f) | {"citations": len(f.citations)} for f in st.findings.values()],
        "evidence_count": len(st.evidence),
        "queries_completed": st.queries,
        "refusals": st.refusals,
    }


@mcp.tool()
@_tool
def run_hunting_query(query: str, purpose: str, hypothesis_id: str | None = None,
                      timespan: str | None = None) -> dict:
    """Run a KQL query in Microsoft Defender XDR advanced hunting (Graph runHuntingQuery).
    Tables: DeviceProcessEvents, DeviceNetworkEvents, EmailEvents, IdentityLogonEvents,
    AlertInfo, CloudAppEvents, etc. Default lookback 30 days unless the query or `timespan`
    (ISO 8601, e.g. P7D) narrows it.
    `purpose`: what this query is meant to establish (required, logged).
    `hypothesis_id`: the APPROVED hypothesis this query tests (omit only for scoping/triage).
    Returns an evidence_id plus a preview; full results are stored as evidence."""
    return _service().run_hunting_query(query, purpose, hypothesis_id, timespan)


@mcp.tool()
@_tool
def run_log_analytics_query(query: str, purpose: str, workspace: str | None = None,
                            timespan: str | None = None, hypothesis_id: str | None = None) -> dict:
    """Run a KQL query against the Sentinel Log Analytics workspace (SigninLogs, AuditLogs,
    SecurityEvent, SecurityAlert, SecurityIncident, CommonSecurityLog, OfficeActivity, ...).
    `workspace`: alias from investigation_status (default: first configured).
    `timespan`: ISO 8601 (default from policy). `purpose` required; `hypothesis_id` as above."""
    return _service().run_log_analytics_query(query, purpose, workspace, timespan, hypothesis_id)


@mcp.tool()
@_tool
def list_incidents(purpose: str, source: str = "sentinel", filter: str | None = None,
                   top: int = 50, workspace: str | None = None,
                   hypothesis_id: str | None = None) -> dict:
    """List incidents (read-only). source='sentinel' (Sentinel ARM API, OData filter e.g.
    "properties/severity eq 'High'") or 'defender' (Graph security/incidents, e.g.
    "status eq 'active'"). Newest first."""
    return _service().list_incidents(purpose, source, filter, top, workspace, hypothesis_id)


@mcp.tool()
@_tool
def get_incident(incident_id: str, purpose: str, source: str = "sentinel",
                 workspace: str | None = None, hypothesis_id: str | None = None) -> dict:
    """Get one incident with its alerts (and for Sentinel: entities and comments).
    For Sentinel use the incident `name` (GUID) from list_incidents; for Defender the numeric id.
    Each part is stored as separate evidence."""
    return _service().get_incident(incident_id, purpose, source, workspace, hypothesis_id)


@mcp.tool()
@_tool
def get_evidence(evidence_id: str, offset: int = 0, limit: int = 100,
                 columns: list[str] | None = None) -> dict:
    """Page through stored results of an earlier query (no new query is run).
    Use to read rows beyond the preview, or to confirm exact values before citing them."""
    return _service().get_evidence(evidence_id, offset, limit, columns)


@mcp.tool()
@_tool
def propose_hypothesis(statement: str, rationale: str) -> dict:
    """Propose an investigative hypothesis for the analyst to approve or reject.
    `statement`: a specific, testable claim (who/what/when). `rationale`: why, citing any
    evidence_ids that motivated it and the queries you intend to run.
    The hypothesis cannot be used for findings until the analyst approves it."""
    svc = _service()
    hid = svc.inv.propose_hypothesis(statement, rationale, svc._actor())
    return {"hypothesis_id": hid, "status": "proposed",
            "next": f"Ask the analyst to review and run: sentinel-harness approve {hid}"}


@mcp.tool()
@_tool
def record_finding(hypothesis_id: str, statement: str, citations: list[dict[str, Any]]) -> dict:
    """Record a factual finding against an APPROVED hypothesis.
    `citations`: list of {"evidence_id": "E-0003", "row": 12, "fields": {"AccountUpn": "x@y",
    "Timestamp": "2026-12-01T10:22:31Z"}}. Every quoted field value is checked against the stored
    evidence row; any mismatch rejects the whole finding. Only state what the cited rows show."""
    svc = _service()
    fid = svc.inv.record_finding(hypothesis_id, statement, citations, svc._actor())
    return {"finding_id": fid, "verified": True}


@mcp.tool()
@_tool
def propose_conclusion(hypothesis_id: str, verdict: str, summary: str,
                       finding_ids: list[str]) -> dict:
    """Propose a verdict for an approved hypothesis: 'supported', 'refuted' or 'inconclusive'.
    'supported'/'refuted' must reference at least one recorded finding. The analyst accepts or
    rejects it with `sentinel-harness conclude`."""
    svc = _service()
    svc.inv.propose_conclusion(hypothesis_id, verdict, summary, finding_ids, svc._actor())
    return {"hypothesis_id": hypothesis_id, "status": "conclusion_proposed",
            "next": f"Analyst: sentinel-harness conclude {hypothesis_id} --accept|--reject"}


@mcp.tool()
@_tool
def add_note(text: str) -> dict:
    """Add an investigator note to the audit log (reasoning, next steps, caveats).
    Notes are not evidence and cannot be cited."""
    entry = _service().log("note.added", {"text": text})
    return {"seq": entry["seq"]}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
