"""switchboard command line: init, set-admin-password, serve, verify, create-agent-key."""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import logging
import os
import secrets as pysecrets
import sys
from pathlib import Path

from .settings import Settings
from .util import SwitchboardError

log = logging.getLogger("switchboard")


def _ask_password() -> str | None:
    pw = getpass.getpass("New admin password (12+ characters): ")
    if pw != getpass.getpass("Repeat it: "):
        print("Passwords do not match.", file=sys.stderr)
        return None
    return pw


def _state(settings: Settings):
    from .app_state import AppState
    return AppState.open(settings)


def cmd_init(args, settings: Settings) -> int:
    from .secretstore import init_master_key
    from .web import auth
    settings.home.mkdir(parents=True, exist_ok=True)
    if args.key_file:
        kf = Path(args.key_file)
        if kf.exists():
            print(f"Master key file {kf} already exists; keeping it.")
        else:
            kf.parent.mkdir(parents=True, exist_ok=True)
            kf.write_text(base64.urlsafe_b64encode(pysecrets.token_bytes(32)).decode() + "\n", encoding="utf-8")
            try:
                os.chmod(kf, 0o600)
            except OSError:
                pass
            print(f"Created master key file {kf}. Set SWITCHBOARD_MASTER_KEY_FILE={kf} when serving. "
                  "Back it up: without it, stored credentials and audit keys cannot be read.")
        os.environ["SWITCHBOARD_MASTER_KEY_FILE"] = str(kf)
    else:
        where = init_master_key(settings)
        print("Master key already exists." if where == "existing" else f"Created master key in the {where}.")
    state = _state(settings)
    if auth.admin_exists(state) and not args.reset_password:
        print("Admin password already exists (use set-admin-password to change it).")
        return 0
    pw = _ask_password()
    if pw is None:
        return 1
    auth.set_admin_password(state, pw)
    print(f"Ready. Home: {settings.home.resolve()}. Start with: switchboard serve")
    return 0


def cmd_set_password(args, settings: Settings) -> int:
    from .web import auth
    pw = _ask_password()
    if pw is None:
        return 1
    auth.set_admin_password(_state(settings), pw)
    print("Admin password changed. Existing sessions end at the next restart.")
    return 0


def cmd_verify(args, settings: Settings) -> int:
    state = _state(settings)
    chains = [args.case] if args.case else state.auditor.chains()
    bad = False
    for chain in chains:
        log_ = state.auditor.server() if chain == "_server" else state.auditor.for_case(chain)
        v = log_.verify()
        if v["ok"]:
            print(f"{chain}: ok, {v['records']} records, head {v['head_hash']}")
        else:
            bad = True
            print(f"{chain}: TAMPERED: {'; '.join(v['problems'])}")
    return 2 if bad else 0


def cmd_verify_export(args, settings: Settings) -> int:
    from .export import verify_export
    from pathlib import Path
    r = verify_export(Path(args.file).read_bytes(), args.fingerprint)
    print(f"case {r.get('case')}, exported {r.get('exported_at')}, signing key {r['fingerprint']}")
    print("timestamp token present (check its chain with openssl ts -verify)" if r["timestamped"]
          else "no trusted timestamp")
    if r["ok"]:
        print("signature ok, every file matches the manifest")
        return 0
    for problem in r["problems"]:
        print(f"PROBLEM: {problem}")
    return 2


def cmd_create_key(args, settings: Settings) -> int:
    key = _state(settings).repo.create_agent_key(args.case, args.label, "admin(cli)")
    print(key)
    print("Shown once. Give it to the agent as SWITCHBOARD_AGENT_KEY.", file=sys.stderr)
    return 0


async def _serve(settings: Settings, state) -> None:
    import uvicorn
    from . import mcp_app
    from .web.app import build as build_admin
    tls = {"ssl_certfile": settings.tls_cert, "ssl_keyfile": settings.tls_key} if settings.tls else {}
    agent_app, _ = mcp_app.build(state)
    servers = [uvicorn.Server(uvicorn.Config(app, host=settings.bind, port=port, lifespan="on", log_level="info",
                                             proxy_headers=False, server_header=False, **tls))
               for app, port in ((agent_app, settings.mcp_port), (build_admin(state), settings.admin_port))]
    scheme = "https" if settings.tls else "http"
    log.warning("Agent endpoint %s://%s:%s (MCP /mcp, web API /api/v1), admin UI %s://%s:%s", scheme, settings.bind, settings.mcp_port,
                scheme, settings.bind, settings.admin_port)
    tasks = [asyncio.create_task(s.serve()) for s in servers]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)  # one stopped (e.g. Ctrl+C): stop the other
    for s in servers:
        s.should_exit = True
    await asyncio.gather(*tasks, return_exceptions=True)


def cmd_serve(args, settings: Settings) -> int:
    settings.check()
    if args.check_only:
        print("Settings ok.")
        return 0
    state = _state(settings)
    from . import __version__
    state.repo.audit(None, "server.started", "system", {"version": __version__, "bind": settings.bind, "mcp_port": settings.mcp_port,
                                                        "admin_port": settings.admin_port, "tls": settings.tls})
    state.engine.recover_on_start()
    asyncio.run(_serve(settings, state))
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="switchboard", description="Read-only, audited SIEM/EDR query broker for AI agents.")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="create the data folder, master key and admin password")
    i.add_argument("--key-file", help="write the master key to this file instead of the OS keyring (containers)")
    i.add_argument("--reset-password", action="store_true", help="also replace an existing admin password")
    sub.add_parser("set-admin-password", help="change the admin password")
    s = sub.add_parser("serve", help="run the agent MCP listener and the admin UI")
    s.add_argument("--check-only", action="store_true", help="validate settings and exit")
    v = sub.add_parser("verify", help="verify audit hash chains")
    v.add_argument("--case", help="only this case (or _server)")
    x = sub.add_parser("verify-export", help="check a case export's signature and file hashes")
    x.add_argument("file")
    x.add_argument("--fingerprint", help="the signing key fingerprint you expect (from the server audit log)")
    k = sub.add_parser("create-agent-key", help="create an agent key for a case (printed once)")
    k.add_argument("--case", required=True)
    k.add_argument("--label", required=True)
    b = sub.add_parser("browser-login", help="sign in to a platform in Chrome and hand the session to Switchboard "
                                             "(run on your desktop with the link from the connection page)")
    b.add_argument("link")
    args = p.parse_args(argv)
    if args.cmd == "browser-login":  # runs on the analyst's desktop: no data folder or settings needed
        from .browser_login import run
        run(args.link)
        return 0
    settings = Settings.from_env()
    handlers = {"init": cmd_init, "set-admin-password": cmd_set_password, "serve": cmd_serve, "verify": cmd_verify,
                "verify-export": cmd_verify_export, "create-agent-key": cmd_create_key}
    try:
        return handlers[args.cmd](args, settings)
    except SwitchboardError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
