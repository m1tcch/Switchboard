"""Analyst CLI. Approvals, reviews and sign-in happen ONLY here, interactively.

Decision commands (approve / reject / review / conclude) require an interactive
terminal and a typed confirmation, so they cannot be driven by an agent's
non-interactive shell.
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap

from . import auth
from .case import CaseError, Investigation, active_case_id, investigations_root, set_active_case
from .config import ConfigError, load_config
from .report import build_report


def _die(msg: str, code: int = 1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def _open(cfg, case_id: str | None) -> Investigation:
    cid = case_id or active_case_id(cfg.home)
    if not cid:
        _die("no active investigation; run `sentinel-harness init` or `sentinel-harness use <case>`")
    return Investigation(cfg.home, cid, channel="cli")


def _analyst_actor(cfg, inv: Investigation) -> dict | None:
    try:
        tp = auth.TokenProvider(cfg.home, inv.tenant, cfg.policy.strict_token_scopes)
        for res in (auth.GRAPH, auth.LOG_ANALYTICS, auth.ARM):
            try:
                return tp.token(res)[1].to_dict()
            except auth.AuthError:
                continue
    except auth.AuthError:
        pass
    print("warning: not signed in; decision will be attributed to the OS user only", file=sys.stderr)
    return None


def _confirm(expected: str, what: str) -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        _die("analyst decisions must be made in an interactive terminal", 2)
    typed = input(f"Type {expected} to confirm {what}: ").strip()
    if typed != expected:
        _die("confirmation did not match; nothing recorded", 3)


def _print_hypothesis(h) -> None:
    print(f"\n{h.id}  [{h.status}]")
    print(textwrap.indent(textwrap.fill(h.statement, 100), "  Statement: "))
    if h.rationale:
        print(textwrap.indent(textwrap.fill(h.rationale, 100), "  Rationale: "))
    if h.verdict:
        print(f"  Proposed verdict: {h.verdict}")
        print(textwrap.indent(textwrap.fill(h.conclusion_summary, 100), "  Summary:   "))
        print(f"  Findings:  {', '.join(h.conclusion_findings) or '-'}")
    print()


def cmd_init(cfg, a):
    tenant = cfg.tenant(a.tenant)
    inv = Investigation.create(cfg.home, a.case, a.title, tenant)
    set_active_case(cfg.home, a.case)
    print(f"Created investigation {a.case} for tenant '{tenant.name}' and made it active.")
    print(f"Folder: {inv.dir}")


def cmd_use(cfg, a):
    set_active_case(cfg.home, a.case)
    inv = _open(cfg, a.case)
    inv.audit.append("case.activated", {"case_id": a.case})
    print(f"Active investigation: {a.case}")


def cmd_list(cfg, a):
    root = investigations_root(cfg.home)
    active = active_case_id(cfg.home)
    for p in sorted(root.glob("*/case.json")) if root.exists() else []:
        meta = json.loads(p.read_text(encoding="utf-8"))
        mark = "*" if meta["case_id"] == active else " "
        print(f"{mark} {meta['case_id']:<24} {meta['tenant']['name']:<16} {meta['title']}")


def _tenant_for(cfg, a):
    if getattr(a, "tenant", None):
        return cfg.tenant(a.tenant)
    return _open(cfg, None).tenant


def cmd_login(cfg, a):
    tenant = _tenant_for(cfg, a)
    print(f"Signing in to tenant '{tenant.name}' ({tenant.tenant_id}) via {tenant.auth_mode} ...")
    ident = auth.login(cfg.home, tenant)
    print(f"Signed in as {ident.upn} (oid {ident.oid}).")
    cid = active_case_id(cfg.home)
    if cid:
        inv = _open(cfg, cid)
        if inv.tenant.name == tenant.name:
            inv.audit.append("auth.login", {"tenant": tenant.name, "auth_mode": tenant.auth_mode},
                             ident.to_dict())


def cmd_logout(cfg, a):
    tenant = _tenant_for(cfg, a)
    auth.logout(cfg.home, tenant)
    cid = active_case_id(cfg.home)
    if cid:
        inv = _open(cfg, cid)
        if inv.tenant.name == tenant.name:
            inv.audit.append("auth.logout", {"tenant": tenant.name})
    print(f"Signed out of '{tenant.name}' (authentication record removed).")


def cmd_whoami(cfg, a):
    inv = _open(cfg, a.case)
    print(json.dumps(_analyst_actor(cfg, inv), indent=2))


def cmd_status(cfg, a):
    inv = _open(cfg, a.case)
    st = inv.state()
    print(f"Investigation {st.case_id}: {st.title}  (tenant {inv.tenant.name})")
    print(f"Queries: {st.queries}  Evidence: {len(st.evidence)}  Refusals: {st.refusals}")
    for h in st.hypotheses.values():
        _print_hypothesis(h)
        for f in st.findings.values():
            if f.hypothesis_id == h.id:
                print(f"    {f.id} [{f.review}] {f.statement}")
                for c in f.citations:
                    print(f"        cites {c['evidence_id']} row {c['row']}: "
                          + ", ".join(f"{k}={json.dumps(v, default=str)[:80]}" for k, v in c["fields"].items()))


def cmd_decide_hypothesis(cfg, a, approve: bool):
    inv = _open(cfg, a.case)
    h = inv.state().hypotheses.get(a.hypothesis)
    if h is None:
        _die(f"unknown hypothesis {a.hypothesis}")
    _print_hypothesis(h)
    _confirm(a.hypothesis, "APPROVAL" if approve else "REJECTION")
    inv.analyst_decide_hypothesis(a.hypothesis, approve, a.note or "", _analyst_actor(cfg, inv))
    print(f"{a.hypothesis} {'approved' if approve else 'rejected'}.")


def cmd_review(cfg, a):
    inv = _open(cfg, a.case)
    f = inv.state().findings.get(a.finding)
    if f is None:
        _die(f"unknown finding {a.finding}")
    print(f"\n{f.id} (hypothesis {f.hypothesis_id})\n  {f.statement}")
    for c in f.citations:
        print(f"  cites {c['evidence_id']} row {c['row']}: {json.dumps(c['fields'], default=str)[:300]}")
    decision = "accepted" if a.decision == "accept" else "disputed"
    _confirm(a.finding, decision.upper())
    inv.analyst_review_finding(a.finding, decision, a.note or "", _analyst_actor(cfg, inv))
    print(f"{a.finding} {decision}.")


def cmd_conclude(cfg, a):
    inv = _open(cfg, a.case)
    h = inv.state().hypotheses.get(a.hypothesis)
    if h is None:
        _die(f"unknown hypothesis {a.hypothesis}")
    _print_hypothesis(h)
    _confirm(a.hypothesis, "ACCEPTANCE of the conclusion" if a.accept else "REJECTION of the conclusion")
    inv.analyst_decide_conclusion(a.hypothesis, a.accept, a.note or "", _analyst_actor(cfg, inv))
    print(f"Conclusion for {a.hypothesis} {'accepted' if a.accept else 'rejected'}.")


def cmd_note(cfg, a):
    inv = _open(cfg, a.case)
    inv.audit.append("note.added", {"text": a.text, "author": "analyst"})
    print("Note recorded.")


def cmd_log(cfg, a):
    inv = _open(cfg, a.case)
    entries = inv.audit.entries()
    if not a.http:
        entries = [e for e in entries if e["event"] != "http.request"]
    for e in entries[-a.tail:]:
        actor = (e.get("actor") or {}).get("upn") or e["os_user"]
        d = e["data"]
        detail = d.get("purpose") or d.get("statement") or d.get("reason") or d.get("text") or d.get("url") or ""
        q = d.get("query")
        print(f"{e['seq']:>5} {e['ts']} {e['channel']:<3} {actor:<30} {e['event']:<24} {str(detail)[:90]}")
        if q and a.queries:
            print(textwrap.indent(q, "        | "))


def cmd_verify(cfg, a):
    inv = _open(cfg, a.case)
    ok, problems = inv.verify()
    inv.audit.append("case.verified", {"ok": ok, "problems": problems})
    print("Integrity: PASS" if ok else "Integrity: FAIL")
    for p in problems:
        print(f"  - {p}")
    sys.exit(0 if ok else 4)


def cmd_report(cfg, a):
    inv = _open(cfg, a.case)
    md = build_report(inv)
    out = a.out or (inv.dir / "report.md")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(md)
    inv.audit.append("report.generated", {"path": str(out)})
    print(f"Report written to {out}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel-harness", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help, case=True):
        sp = sub.add_parser(name, help=help)
        if case:
            sp.add_argument("--case", help="investigation id (default: active)")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("init", cmd_init, "create an investigation and make it active", case=False)
    sp.add_argument("--case", required=True)
    sp.add_argument("--tenant", required=True, help="tenant profile name from config.toml")
    sp.add_argument("--title", required=True)

    sp = add("use", cmd_use, "switch the active investigation", case=False)
    sp.add_argument("case")
    add("list", cmd_list, "list investigations", case=False)

    sp = add("login", cmd_login, "interactive SSO sign-in (run in your own terminal)", case=False)
    sp.add_argument("--tenant")
    sp = add("logout", cmd_logout, "forget the sign-in for a tenant", case=False)
    sp.add_argument("--tenant")
    add("whoami", cmd_whoami, "show the signed-in identity")
    add("status", cmd_status, "show hypotheses, findings, evidence")

    for name, approve in (("approve", True), ("reject", False)):
        sp = add(name, lambda c, a, ap=approve: cmd_decide_hypothesis(c, a, ap), f"{name} a hypothesis")
        sp.add_argument("hypothesis")
        sp.add_argument("--note")

    sp = add("review", cmd_review, "accept or dispute a finding")
    sp.add_argument("finding")
    sp.add_argument("decision", choices=["accept", "dispute"])
    sp.add_argument("--note")

    sp = add("conclude", cmd_conclude, "accept or reject a proposed conclusion")
    sp.add_argument("hypothesis")
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("--accept", action="store_true")
    g.add_argument("--reject", action="store_true")
    sp.add_argument("--note")

    sp = add("note", cmd_note, "add an analyst note to the audit log")
    sp.add_argument("text")

    sp = add("log", cmd_log, "show the audit log")
    sp.add_argument("--tail", type=int, default=50)
    sp.add_argument("--http", action="store_true", help="include raw HTTP entries")
    sp.add_argument("--queries", action="store_true", help="print query text")

    add("verify", cmd_verify, "verify audit hash chain and evidence integrity")
    sp = add("report", cmd_report, "write a markdown report")
    sp.add_argument("--out")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config()
        args.fn(cfg, args)
    except (ConfigError, CaseError, auth.AuthError) as exc:
        _die(str(exc))


if __name__ == "__main__":
    main()
