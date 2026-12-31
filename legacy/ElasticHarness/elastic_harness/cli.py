"""Human-operated CLI: case setup, login, hypothesis approval, finding confirmation, verification, reports.

Approval/confirmation commands require an interactive terminal AND the case approver passphrase,
so the agent cannot perform them. Every command is written to the case audit log.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any

from . import secrets as vault
from .audit import human_actor
from .case import HYP_OUTCOMES, Case, list_cases
from .client import PRIV_CHECK_BODY, PRIV_CHECK_PATH, ElasticClient, parse_privileges
from .config import (DEFAULT_USER_AGENT, HarnessError, Profile, get_active, get_profile, load_profiles,
                     save_profile, set_active)
from .report import build_report, render_evidence
from .session import active_case, client_for


def _require_tty() -> None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise HarnessError("This command must be run by a human in an interactive terminal.")


def _passphrase(prompt: str = "Approver passphrase: ") -> str:
    _require_tty()
    return getpass.getpass(prompt)


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


# ---------------------------------------------------------------------------- case
def cmd_init_case(a: argparse.Namespace) -> None:
    _require_tty()
    pw = getpass.getpass("Set approver passphrase (min 8 chars; do NOT share it with the agent): ")
    if pw != getpass.getpass("Repeat passphrase: "):
        raise HarnessError("Passphrases do not match.")
    case = Case.init(a.name, pw, human_actor(), a.description or "")
    set_active(case=case.name)
    print(f"Case '{case.name}' created at {case.dir} and set active.")


def cmd_use_case(a: argparse.Namespace) -> None:
    case = Case(a.name)
    set_active(case=case.name)
    case.log("case.activated", human_actor(), {})
    print(f"Active case: {case.name}")


def cmd_cases(a: argparse.Namespace) -> None:
    act = get_active().get("case")
    for c in list_cases():
        print(("* " if c == act else "  ") + c)


# ---------------------------------------------------------------------------- connection
def cmd_configure(a: argparse.Namespace) -> None:
    case = active_case()
    existing = load_profiles().get(a.profile)
    p = existing or Profile(name=a.profile, url=a.url or "")
    if a.url:
        p.url = a.url
    if a.mode:
        p.mode = a.mode
    if a.ca_cert is not None:
        p.ca_cert = a.ca_cert or None
    if a.insecure:
        p.verify_tls = False
    if a.verify:
        p.verify_tls = True
    if a.user_agent:
        p.user_agent = a.user_agent
    if a.max_size:
        p.max_size = a.max_size
    if a.kibana_provider_type:
        p.kibana_provider_type = a.kibana_provider_type
    if a.kibana_provider_name:
        p.kibana_provider_name = a.kibana_provider_name
    save_profile(p)
    set_active(profile=p.name)
    case.log("profile.configured", human_actor(), {"profile": p.public_dict()})
    if not p.verify_tls:
        print("WARNING: TLS verification disabled for this profile (recorded in the audit log).")
    _print(p.public_dict())


def cmd_login(a: argparse.Namespace) -> None:
    _require_tty()
    case = active_case()
    profile = get_profile(a.profile)
    client = ElasticClient(profile, None)
    method = a.method
    try:
        if method == "apikey":
            enc = getpass.getpass("Encoded API key (base64 'id:key'), or leave blank to enter id + key: ")
            if enc.strip():
                creds = client.login_apikey(encoded=enc)
            else:
                kid = input("API key id: ").strip()
                creds = client.login_apikey(key_id=kid, api_key=getpass.getpass("API key secret: "))
        elif method == "password":
            user = a.username or input("Username: ").strip()
            creds = client.login_password(user, getpass.getpass("Password: "), a.store_password)
        elif method == "cookie":
            creds = client.login_cookie(getpass.getpass(f"Kibana session cookie value ({a.cookie_name}): "),
                                        a.cookie_name)
        else:
            raise HarnessError("Unknown login method")
        actor = human_actor()
        _, who = case.run_query(client, kind="authenticate", method="GET", path="/_security/_authenticate",
                                params=None, body=None, purpose="login: verify credential", hypothesis_id=None,
                                index=None, actor=actor)
        if who.status != 200:
            raise HarnessError(f"Credential check failed (HTTP {who.status}).")
        _, pr = case.run_query(client, kind="privilege_check", method="POST", path=PRIV_CHECK_PATH, params=None,
                               body=PRIV_CHECK_BODY, purpose="login: check for write-capable privileges",
                               hypothesis_id=None, index=None, actor=actor)
        priv = parse_privileges(pr.status, pr.data)
        if priv.get("write_capable") and not a.allow_write_capable:
            case.log("auth.login_refused", actor, {"profile": profile.name, "method": method, "privileges": priv})
            raise HarnessError(
                "This credential holds write-capable privileges: "
                f"{priv.get('cluster_write_privileges')} / {priv.get('index_write_privileges_on_*')}. "
                "Use a read-only API key (see README), or re-run with --allow-write-capable to accept it "
                "(the harness still blocks all writes; the acceptance is audited).")
        vault.set_credentials(profile.name, creds)
        set_active(profile=profile.name)
        case.log("auth.login", actor, {
            "profile": profile.name, "method": method, "credential_type": creds["type"],
            "username": who.data.get("username"), "authentication_type": who.data.get("authentication_type"),
            "privileges": priv, "write_capable_accepted": bool(priv.get("write_capable") and a.allow_write_capable)})
        print(f"Logged in to {profile.url} as {who.data.get('username')} ({creds['type']}). "
              f"Write-capable: {priv.get('write_capable')}. Secret stored in Windows Credential Manager.")
    finally:
        client.close()


def cmd_logout(a: argparse.Namespace) -> None:
    case = active_case()
    profile = get_profile(a.profile)
    vault.delete_credentials(profile.name)
    case.log("auth.logout", human_actor(), {"profile": profile.name})
    print(f"Credentials for '{profile.name}' removed.")


def cmd_status(a: argparse.Namespace) -> None:
    case = active_case()
    profile = get_profile()
    client = client_for(profile)
    try:
        actor = human_actor()
        _, who = case.run_query(client, kind="authenticate", method="GET", path="/_security/_authenticate",
                                params=None, body=None, purpose="status check", hypothesis_id=None, index=None,
                                actor=actor)
        _, pr = case.run_query(client, kind="privilege_check", method="POST", path=PRIV_CHECK_PATH, params=None,
                               body=PRIV_CHECK_BODY, purpose="status: privilege check", hypothesis_id=None,
                               index=None, actor=actor)
    finally:
        client.close()
    _print({"case": case.name, "profile": profile.name, "endpoint": profile.url, "mode": profile.mode,
            "user": who.data.get("username") if isinstance(who.data, dict) else None,
            "privileges": parse_privileges(pr.status, pr.data)})


# ---------------------------------------------------------------------------- review
def _show_hyp(h: dict[str, Any]) -> None:
    print(f"\n=== {h['hypothesis_id']} [{h['status']}] proposed by {h['proposed_by']} at {h['proposed_at']}")
    print(f"Statement : {h['statement']}")
    print(f"Rationale : {h.get('rationale')}")
    print(f"Test plan : {h.get('test_plan')}")


def _show_finding(f: dict[str, Any]) -> None:
    print(f"\n=== {f['finding_id']} [{f['status']}] for {f['hypothesis_id']} (confidence {f['confidence']})")
    print(f"Statement: {f['statement']}")
    print("Evidence (verbatim from stored, hash-verified log results):")
    for e in f["evidence"]:
        print(render_evidence(e))


def cmd_hypotheses(a: argparse.Namespace) -> None:
    case = active_case()
    for h in case.state()["hypotheses"].values():
        if not a.status or h["status"] == a.status:
            _show_hyp(h)


def cmd_findings(a: argparse.Namespace) -> None:
    case = active_case()
    for f in case.state()["findings"].values():
        if not a.status or f["status"] == a.status:
            _show_finding(f)


def cmd_queries(a: argparse.Namespace) -> None:
    case = active_case()
    for q in list(case.state()["queries"].values())[-a.tail:]:
        print(f"{q['query_id']} {q['ts']} {q['actor']} {q['kind']} {q.get('index') or ''} "
              f"HTTP {q['status']} {json.dumps(q.get('result_summary'), default=str)} — {q['purpose']}")


def cmd_review(a: argparse.Namespace) -> None:
    _require_tty()
    case = active_case()
    st = case.state()
    pending_h = [h for h in st["hypotheses"].values() if h["status"] == "proposed"]
    pending_f = [f for f in st["findings"].values() if f["status"] == "proposed"]
    if not pending_h and not pending_f:
        print("Nothing awaiting review.")
        return
    pw = _passphrase()
    case.check_passphrase(pw)
    actor = human_actor()
    for h in pending_h:
        _show_hyp(h)
        choice = input("[a]pprove / [r]eject / [s]kip? ").strip().lower()
        if choice in ("a", "r"):
            note = input("Note (recorded in audit log): ").strip()
            (case.approve_hypothesis if choice == "a" else case.reject_hypothesis)(h["hypothesis_id"], note, actor, pw)
            print("Recorded.")
    for f in pending_f:
        _show_finding(f)
        choice = input("[c]onfirm / [r]eject / [s]kip? ").strip().lower()
        if choice in ("c", "r"):
            note = input("Note (recorded in audit log): ").strip()
            (case.confirm_finding if choice == "c" else case.reject_finding)(f["finding_id"], note, actor, pw)
            print("Recorded.")


def _decide(fn_name: str, obj_id: str, note: str, **kw: Any) -> None:
    case = active_case()
    pw = _passphrase()
    getattr(case, fn_name)(obj_id, note=note, actor=human_actor(), passphrase=pw, **kw)
    print(f"{obj_id}: {fn_name.replace('_', ' ')} recorded.")


def cmd_approve(a): _decide("approve_hypothesis", a.id, a.note or "")
def cmd_reject(a): _decide("reject_hypothesis", a.id, a.note or "")
def cmd_close(a): _decide("close_hypothesis", a.id, a.note or "", outcome=a.outcome)
def cmd_confirm(a): _decide("confirm_finding", a.id, a.note or "")
def cmd_reject_finding(a): _decide("reject_finding", a.id, a.note or "")


# ---------------------------------------------------------------------------- integrity & reporting
def cmd_verify(a: argparse.Namespace) -> None:
    case = active_case()
    res = case.verify()
    case.log("case.verified", human_actor(), res)
    _print(res)
    if not res["ok"]:
        sys.exit(2)


def cmd_report(a: argparse.Namespace) -> None:
    case = active_case()
    md = build_report(case)
    out = Path(a.out) if a.out else case.reports_dir / f"report-{case.name}-{len(case.records())}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    case.log("report.generated", human_actor(), {"path": str(out)})
    print(f"Report written: {out}")


def cmd_log(a: argparse.Namespace) -> None:
    case = active_case()
    for r in case.records()[-a.tail:]:
        d = r["details"]
        brief = {k: d.get(k) for k in ("query_id", "hypothesis_id", "finding_id", "purpose", "status", "tool",
                                       "reason", "error", "method", "path") if d.get(k) is not None}
        print(f"{r['seq']:>6} {r['ts']} {r['actor']:<40} {r['action']:<22} {json.dumps(brief, default=str)}")


# ---------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="eh", description="Elastic Harness — human operator CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init-case", help="create a case (sets approver passphrase)")
    s.add_argument("name"); s.add_argument("--description"); s.set_defaults(fn=cmd_init_case)
    s = sub.add_parser("use-case"); s.add_argument("name"); s.set_defaults(fn=cmd_use_case)
    sub.add_parser("cases").set_defaults(fn=cmd_cases)

    s = sub.add_parser("configure", help="create/update a connection profile")
    s.add_argument("--profile", default="default")
    s.add_argument("--url", help="Elasticsearch URL (mode elasticsearch) or Kibana base URL (mode kibana)")
    s.add_argument("--mode", choices=["elasticsearch", "kibana"])
    s.add_argument("--ca-cert", help="path to CA bundle (empty string to clear)")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--insecure", action="store_true", help="disable TLS verification (audited)")
    g.add_argument("--verify", action="store_true", help="re-enable TLS verification")
    s.add_argument("--user-agent", help=f"Chromium UA string (default: {DEFAULT_USER_AGENT})")
    s.add_argument("--max-size", type=int)
    s.add_argument("--kibana-provider-type"); s.add_argument("--kibana-provider-name")
    s.set_defaults(fn=cmd_configure)

    s = sub.add_parser("login", help="authenticate (API key, username/password, or Kibana session cookie)")
    s.add_argument("--profile")
    s.add_argument("--method", choices=["apikey", "password", "cookie"], default="apikey")
    s.add_argument("--username")
    s.add_argument("--store-password", action="store_true",
                   help="if no token service: keep password in Credential Manager for Basic auth")
    s.add_argument("--cookie-name", default="sid")
    s.add_argument("--allow-write-capable", action="store_true",
                   help="accept a credential that has write privileges (harness still blocks writes)")
    s.set_defaults(fn=cmd_login)
    s = sub.add_parser("logout"); s.add_argument("--profile"); s.set_defaults(fn=cmd_logout)
    sub.add_parser("status").set_defaults(fn=cmd_status)

    s = sub.add_parser("hypotheses"); s.add_argument("--status"); s.set_defaults(fn=cmd_hypotheses)
    s = sub.add_parser("findings"); s.add_argument("--status"); s.set_defaults(fn=cmd_findings)
    s = sub.add_parser("queries"); s.add_argument("--tail", type=int, default=50); s.set_defaults(fn=cmd_queries)
    sub.add_parser("review", help="interactively approve/reject hypotheses and findings").set_defaults(fn=cmd_review)
    for name, fn in (("approve", cmd_approve), ("reject", cmd_reject), ("confirm", cmd_confirm),
                     ("reject-finding", cmd_reject_finding)):
        s = sub.add_parser(name); s.add_argument("id"); s.add_argument("--note"); s.set_defaults(fn=fn)
    s = sub.add_parser("close", help="close an approved hypothesis with an outcome")
    s.add_argument("id"); s.add_argument("--outcome", required=True, choices=HYP_OUTCOMES); s.add_argument("--note")
    s.set_defaults(fn=cmd_close)

    sub.add_parser("verify", help="verify audit chain + evidence hashes").set_defaults(fn=cmd_verify)
    s = sub.add_parser("report"); s.add_argument("--out"); s.set_defaults(fn=cmd_report)
    s = sub.add_parser("log"); s.add_argument("--tail", type=int, default=40); s.set_defaults(fn=cmd_log)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except HarnessError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
