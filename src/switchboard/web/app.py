"""Admin listener: cases, connections, write-only credentials, agent keys, settings.

Only the admin session cookie authenticates here; an agent key (Bearer header) is ignored. Every POST
carries a CSRF token. Secrets are accepted in forms and never rendered back.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from markupsafe import Markup, escape

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from .. import __version__, connectors, metrics
from ..cases import APPROVAL_MODES, TLP
from ..countries import BY_NAME
from .. import browser_login
from ..caller import DEFAULT_UA
from ..util import NotFound, SwitchboardError
from . import auth, charts

HERE = Path(__file__).parent
ACTOR = "admin"



def when(ts: str | None) -> Markup:
    """A stored UTC timestamp as '01 Jan 02:05' in a <time> element; the full value is on hover."""
    if not ts:
        return Markup("—")
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return Markup(escape(ts))
    return Markup(f'<time datetime="{escape(ts)}" title="{escape(ts)}">{d:%d %b %H:%M} UTC</time>')

class Web:
    def __init__(self, state):
        self.s = state
        self.repo = state.repo
        self.sessions = auth.Sessions()
        self.templates = Jinja2Templates(directory=str(HERE / "templates"))
        self.templates.env.filters["when"] = when
        self.templates.env.globals["version"] = __version__
        self.pending: dict[int, dict] = {}  # device-code sign-ins in progress, per connection id
        self.tickets = browser_login.Tickets()
        self.secure = bool(state.settings.tls)

    # ------------------------------------------------------------------ plumbing
    def render(self, request: Request, name: str, ctx: dict | None = None, status: int = 200) -> Response:
        sess = getattr(request.state, "session", None)
        waiting = self.s.db.conn.execute(
            "SELECT COUNT(*) FROM query q JOIN case_ c ON c.id=q.case_id "
            "WHERE q.status='pending_approval' AND c.status='open'").fetchone()[0] if sess else 0
        base = {"csrf": sess["csrf"] if sess else None, "platforms": connectors.platforms(),
                "approval_modes": APPROVAL_MODES, "waiting_total": waiting, "tlp_levels": TLP, "countries": BY_NAME}
        return self.templates.TemplateResponse(request, name, {**base, **(ctx or {})}, status_code=status)

    def error(self, request: Request, message: str, status: int = 400) -> Response:
        return self.render(request, "error.html", {"message": message}, status)

    def page(self, fn, post: bool = False):
        """Require an admin session (and CSRF on POST); turn Switchboard errors into a 400 page."""
        async def handler(request: Request) -> Response:
            sess = self.sessions.get(request.cookies.get(auth.COOKIE))
            if sess is None:
                return RedirectResponse("/login", 303)
            request.state.session = sess
            form = None
            if request.method == "POST":
                form = await request.form()
                if form.get("csrf") != sess["csrf"]:
                    return self.error(request, "Missing or invalid CSRF token. Reload the page and try again.", 403)
            try:
                return await fn(request, form) if post or form is not None else await fn(request)
            except NotFound as e:
                return self.error(request, str(e), 404)
            except SwitchboardError as e:
                return self.error(request, str(e), 400)
        return handler

    @staticmethod
    def jfield(form, key: str, label: str, default: Any = None) -> Any:
        raw = (form.get(key) or "").strip()
        if not raw:
            return default
        try:
            return json.loads(raw)
        except json.JSONDecodeError as e:
            raise SwitchboardError(f"{label} must be valid JSON ({e.msg} at position {e.pos}).") from None

    def config_from(self, form, cn, platform: str) -> dict:
        """The platform's setup fields (cfg_<platform>_<name>), then any advanced JSON merged on top."""
        out: dict[str, Any] = {}
        for f in cn.config_fields:
            key, kind = f"cfg_{platform}_{f['name']}", f.get("type", "text")
            if kind == "bool":
                if f"{key}__present" in form:  # unticked checkboxes are not posted
                    out[f["name"]] = form.get(key) == "on"
                continue
            raw = (form.get(key) or "").strip()
            if not raw:
                continue
            if kind == "number":
                try:
                    out[f["name"]] = float(raw)
                except ValueError:
                    raise SwitchboardError(f"{f['label']} must be a number.") from None
            else:
                out[f["name"]] = {"true": True, "false": False}.get(raw, raw) if kind == "select" else raw
        extra = self.jfield(form, "config", "Advanced config", {})
        if not isinstance(extra, dict):
            raise SwitchboardError("Advanced config must be a JSON object.")
        return {**out, **extra}

    @staticmethod
    def policy_from(form) -> dict | None:
        """Policy number fields (pol_<name>; blank = inherit), or legacy JSON in `policy`. None = not posted."""
        from ..policy import Policy
        names = list(Policy().as_dict())
        if not any(f"pol_{n}" in form for n in names):
            return Web.jfield(form, "policy", "Policy", {}) if "policy" in form else None
        out = {}
        for n in names:
            raw = (form.get(f"pol_{n}") or "").strip()
            if raw:
                if not raw.isdigit():
                    raise SwitchboardError(f"{n.replace('_', ' ')} must be a whole number.")
                out[n] = int(raw)
        return out

    @staticmethod
    def headers_from(form) -> dict:
        raw = (form.get("extra_headers") or "").strip()
        if raw.startswith("{"):
            return Web.jfield(form, "extra_headers", "Extra headers", {})
        out = {}
        for line in raw.splitlines():
            if line.strip():
                name, sep, value = line.partition(":")
                if not sep or not name.strip():
                    raise SwitchboardError(f"Extra header line {line.strip()!r} must look like 'Name: value'.")
                out[name.strip()] = value.strip()
        return out

    # ------------------------------------------------------------------ login
    async def login_page(self, request: Request) -> Response:
        if not auth.admin_exists(self.s):
            return self.render(request, "login.html", {"no_admin": True})
        import secrets as pysecrets
        pre = pysecrets.token_urlsafe(24)
        resp = self.render(request, "login.html", {"pre": pre})
        resp.set_cookie(auth.PRE_COOKIE, pre, httponly=True, samesite="strict", secure=self.secure, max_age=900)
        return resp

    async def login(self, request: Request) -> Response:
        if self.sessions.limited():
            return self.render(request, "login.html", {"error": "Too many failed attempts. Wait a minute."}, 429)
        form = await request.form()
        pre = request.cookies.get(auth.PRE_COOKIE)
        if not pre or form.get("csrf") != pre:
            return self.error(request, "Login form expired. Reload the page.", 403)
        if not auth.check_admin_password(self.s, form.get("password") or ""):
            self.sessions.failed()
            self.repo.audit(None, "admin.login_failed", "anonymous", {"client": request.client.host if request.client else None})
            return self.render(request, "login.html", {"error": "Wrong password.", "pre": pre}, 401)
        token, _ = self.sessions.create()
        self.repo.audit(None, "admin.login", ACTOR, {"client": request.client.host if request.client else None})
        resp = RedirectResponse("/", 303)
        resp.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict", secure=self.secure,
                        max_age=auth.SESSION_SECONDS)
        resp.delete_cookie(auth.PRE_COOKIE)
        return resp

    async def logout(self, request: Request, form) -> Response:
        self.sessions.drop(request.cookies.get(auth.COOKIE))
        self.repo.audit(None, "admin.logout", ACTOR, {})
        resp = RedirectResponse("/login", 303)
        resp.delete_cookie(auth.COOKIE)
        return resp

    # ------------------------------------------------------------------ cases
    async def cases(self, request: Request) -> Response:
        self.repo.expire_cases()
        return self.render(request, "cases.html", {"cases": self.repo.list_cases()})

    async def create_case(self, request: Request, form) -> Response:
        cid = (form.get("case_id") or "").strip()
        self.repo.create_case(cid, (form.get("title") or "").strip(), form.get("approval_mode") or "manual", ACTOR)
        if form.get("tlp") or form.get("country") or form.get("privileged"):
            self.repo.update_case(cid, ACTOR, **self.tags_from(form))
        return RedirectResponse(f"/cases/{cid}", 303)

    @staticmethod
    def tags_from(form) -> dict:
        out = {"tlp": form.get("tlp"), "country": form.get("country")}
        if form.get("privileged__present") or form.get("privileged"):
            out["privileged"] = bool(form.get("privileged"))
        return out

    def policy_fields(self, current: dict | None, inherited: dict | None = None) -> list[dict]:
        labels = {"default_range_hours": "Default time range (hours)", "max_range_days": "Maximum time range (days)",
                  "concurrency": "Queries at once per platform", "rate_per_min": "Queries per minute per platform",
                  "page_rows": "Rows per page returned to the agent"}
        base = inherited or self.s.engine.policy_for({"policy": {}}, None).as_dict()
        return [{"name": n, "label": labels.get(n, n), "value": (current or {}).get(n), "inherit": base[n]}
                for n in base]

    async def case(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        self.repo.expire_cases()
        case = self.repo.get_case(cid)
        return self.render(request, "case.html", {
            "case": case, "connections": self.repo.list_connections(cid),
            "board_svg": charts.switchboard(metrics.switchboard(self.s.db, cid)),
            "pending": len(self.s.engine.pending(cid)), "keys": self.repo.list_agent_keys(cid),
            "policy_fields": self.policy_fields(case["policy"]),
            "setup": {p: connectors.get(p) for p in connectors.platforms()}})

    async def case_settings(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        self.repo.update_case(cid, ACTOR, title=form.get("title"), approval_mode=form.get("approval_mode"),
                              policy=self.policy_from(form) or {}, expires_at=form.get("expires_at"),
                              **self.tags_from(form))
        return RedirectResponse(f"/cases/{cid}", 303)

    async def close_case(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        self.repo.close_case(cid, ACTOR)
        return RedirectResponse(f"/cases/{cid}", 303)

    async def purge_case(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        if (form.get("confirm") or "").strip() != cid:
            raise SwitchboardError("Type the case id to confirm the purge.")
        self.repo.purge_evidence(cid, ACTOR)
        return RedirectResponse(f"/cases/{cid}", 303)

    # ------------------------------------------------------------------ connections
    async def create_connection(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        name = (form.get("name") or "").strip()
        platform = form.get("platform") or ""
        cn = connectors.get(platform)
        method = form.get(f"auth_{platform}") or form.get("auth_method") or ""
        self.repo.create_connection(cid, name, platform, self.config_from(form, cn, platform), method, ACTOR)
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    async def connection(self, request: Request) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        conn = self.repo.get_connection(cid, name)
        cn = connectors.get(conn["platform"])
        fields = {m: cn.sign_in_fields(m) for m in cn.auth_methods}
        return self.render(request, "connection.html", {
            "case": self.repo.get_case(cid), "conn": conn, "connector": cn, "fields": fields,
            "config_json": json.dumps(conn["config"], indent=2),
            "extra_headers_text": "\n".join(f"{k}: {v}" for k, v in (conn["caller"].get("extra_headers") or {}).items()),
            "policy_fields": self.policy_fields(conn["policy"]),
            "probe_json": json.dumps(conn["probe"], indent=2, default=str) if conn["probe"] else None,
            "pending": (self.pending.get(conn["id"]) or {}).get("public"),
            "browser_cookie_platforms": list(browser_login.COOKIE),
            "default_ua": __import__("switchboard.caller", fromlist=["DEFAULT_UA"]).DEFAULT_UA})

    async def update_connection(self, request: Request, form) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        caller: dict[str, Any] = {"extra_headers": self.headers_from(form),
                                  "client_hints": form.get("client_hints", "on") == "on"}
        if (form.get("user_agent") or "").strip():
            caller["user_agent"] = form["user_agent"].strip()
        mode = form.get("approval_mode") or None
        conn = self.repo.get_connection(cid, name)
        policy = self.policy_from(form)
        self.repo.update_connection(cid, name, ACTOR, config=self.config_from(form, connectors.get(conn["platform"]),
                                                                              conn["platform"]),
                                    caller=caller, policy=policy if policy is not None else {}, approval_mode=mode)
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    def _probe(self, conn: dict) -> None:
        cn = connectors.get(conn["platform"])
        try:
            probe = cn.probe(self.s.gateway.context(self.repo.get_connection_by_id(conn["id"]), actor=ACTOR))
        except Exception as e:  # a failed probe is shown, never fatal
            probe = {"write_capable": None, "identity": None, "error": str(e)[:500]}
        self.repo.set_probe(conn["id"], probe)

    async def credential(self, request: Request, form) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        conn = self.repo.get_connection(cid, name)
        cn = connectors.get(conn["platform"])
        method = form.get("method") or conn["auth_method"]
        if method not in cn.auth_methods:
            raise SwitchboardError(f"{conn['platform']} supports {cn.auth_methods}.")
        inputs = {f["name"]: form.get(f["name"]) or "" for f in cn.sign_in_fields(method)}
        # platform calls can take minutes; keep them off the event loop the agent port shares
        result = await run_in_threadpool(cn.sign_in, conn, method, inputs, self.s.gateway.client_for(conn))
        if method != conn["auth_method"]:
            self.repo.update_connection(cid, name, ACTOR, auth_method=method)
        if "pending" in result:
            self._start_pending(conn, method, result["pending"])
        else:
            self.repo.put_credential(conn["id"], method, result, ACTOR)
            await run_in_threadpool(self._probe, conn)
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    def _start_pending(self, conn: dict, method: str, pending: dict) -> None:
        entry = {"public": {**pending.get("display", {}), "status": "waiting for you to sign in"}}
        self.pending[conn["id"]] = entry
        self.repo.audit(conn["case_id"], "credential.signin_started", ACTOR, {"connection": conn["name"], "method": method})
        cn = connectors.get(conn["platform"])

        def run():
            try:
                secret = cn.complete_sign_in(conn, pending, self.s.gateway.client_for(conn))
                self.repo.put_credential(conn["id"], method, secret, ACTOR)
                self._probe(conn)
                entry["public"] = {"status": "signed in"}
            except Exception as e:
                entry["public"] = {"status": "sign-in failed", "error": str(e)[:500]}
                self.repo.audit(conn["case_id"], "credential.signin_failed", ACTOR,
                                {"connection": conn["name"], "error": str(e)[:500]})
        threading.Thread(target=run, daemon=True, name=f"signin-{conn['id']}").start()

    async def start_browser_login(self, request: Request, form) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        conn = self.repo.get_connection(cid, name)
        if conn["platform"] not in browser_login.COOKIE:
            raise SwitchboardError(f"{conn['platform']} has no session cookie sign-in to capture from a browser.")
        if not conn["config"].get("url"):
            raise SwitchboardError("This connection has no web address to sign in at: set its URL (GUI or dashboard "
                                   "mode) first.")
        link = f"{str(request.base_url).rstrip('/')}/browser-login/{self.tickets.create(conn['id'])}"
        self.pending[conn["id"]] = {"public": {"status": "waiting for the browser sign-in",
                                               "helper_command": f"switchboard browser-login {link}"}}
        self.repo.audit(cid, "credential.browser_login_started", ACTOR, {"connection": name})
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    def _ticket_connection(self, request: Request) -> dict | None:
        conn_id = self.tickets.get(request.path_params["ticket"])
        conn = self.repo.get_connection_by_id(conn_id) if conn_id is not None else None
        return conn if conn and self.repo.get_case(conn["case_id"])["status"] == "open" else None

    async def browser_login_info(self, request: Request) -> Response:
        """For the desktop helper, which has the one-time link but no admin session."""
        conn = self._ticket_connection(request)
        if conn is None:
            return JSONResponse({"error": "expired or unknown sign-in link"}, status_code=404)
        return JSONResponse({"url": conn["config"]["url"], "platform": conn["platform"], "connection": conn["name"],
                             "case": conn["case_id"], "user_agent": conn["caller"].get("user_agent") or DEFAULT_UA})

    async def browser_login_done(self, request: Request) -> Response:
        conn = self._ticket_connection(request)
        if conn is None:
            return JSONResponse({"error": "expired or unknown sign-in link"}, status_code=404)
        cn = connectors.get(conn["platform"])
        try:
            body = await request.json()
            old = (self.repo.get_credential(conn["id"]) or {}).get("secret")
            inputs = browser_login.cookie_inputs(conn["platform"], body.get("cookies"), old)
            secret = await run_in_threadpool(cn.sign_in, conn, "session_cookie", inputs,
                                             self.s.gateway.client_for(conn))
        except (SwitchboardError, ValueError, AttributeError) as e:
            self.repo.audit(conn["case_id"], "credential.browser_login_failed", "admin:browser",
                            {"connection": conn["name"], "error": str(e)[:300]})
            return JSONResponse({"error": str(e)}, status_code=400)
        self.tickets.consume(request.path_params["ticket"])
        if conn["auth_method"] != "session_cookie":
            self.repo.update_connection(conn["case_id"], conn["name"], ACTOR, auth_method="session_cookie")
        self.repo.put_credential(conn["id"], "session_cookie", secret, ACTOR)
        await run_in_threadpool(self._probe, conn)
        self.pending[conn["id"]] = {"public": {"status": "signed in from the browser"}}
        self.repo.audit(conn["case_id"], "credential.browser_login_done", ACTOR,
                        {"connection": conn["name"], "cookies": sorted({c.get("name") for c in body["cookies"]})})
        return JSONResponse({"ok": True, "status": f"{conn['name']} in case {conn['case_id']} is signed in"})

    async def delete_credential(self, request: Request, form) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        conn = self.repo.get_connection(cid, name)
        self.repo.delete_credential(conn["id"], ACTOR)
        self.pending.pop(conn["id"], None)
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    async def probe(self, request: Request, form) -> Response:
        cid, name = request.path_params["cid"], request.path_params["name"]
        await run_in_threadpool(self._probe, self.repo.get_connection(cid, name))
        return RedirectResponse(f"/cases/{cid}/connections/{name}", 303)

    # ------------------------------------------------------------------ agent keys
    async def keys(self, request: Request) -> Response:
        cid = request.path_params["cid"]
        return self.render(request, "keys.html", {"case": self.repo.get_case(cid), "keys": self.repo.list_agent_keys(cid),
                                                  "models": self._models()})

    def _models(self) -> list[str]:
        from .. import metrics
        return list(metrics.prices_and_default(self.s.db)[0])

    async def create_key(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        label = (form.get("label") or "").strip() or "agent"
        model = (form.get("model") or "").strip() or None
        key = self.repo.create_agent_key(cid, label, ACTOR, model=model)
        host = self.s.settings.bind if self.s.settings.bind not in ("0.0.0.0", "::") else "127.0.0.1"
        scheme = "https" if self.s.settings.tls else "http"
        snippet = json.dumps({"mcpServers": {"switchboard": {
            "type": "http", "url": f"{scheme}://{host}:{self.s.settings.mcp_port}/mcp",
            "headers": {"Authorization": "Bearer ${SWITCHBOARD_AGENT_KEY}",
                        **({"X-Switchboard-Model": model} if model else {})}}}}, indent=2)
        return self.render(request, "keys.html", {"case": self.repo.get_case(cid), "keys": self.repo.list_agent_keys(cid),
                                                  "new_key": key, "snippet": snippet, "models": self._models()})

    async def revoke_key(self, request: Request, form) -> Response:
        cid = request.path_params["cid"]
        kid = int(request.path_params["kid"])
        if not any(k["id"] == kid for k in self.repo.list_agent_keys(cid)):
            raise NotFound("No such key in this case.")
        self.repo.revoke_agent_key(kid, ACTOR)
        return RedirectResponse(f"/cases/{cid}/keys", 303)

    # ------------------------------------------------------------------ global settings
    async def settings(self, request: Request) -> Response:
        from .. import metrics
        prices, default = metrics.prices_and_default(self.s.db)
        current = self.repo.get_setting("policy", {})
        return self.render(request, "settings.html", {
            "policy_fields": self.policy_fields(current, __import__("switchboard.policy", fromlist=["Policy"]).Policy().as_dict()),
            "prices": prices, "cost_model": default})

    @staticmethod
    def prices_from(form) -> dict:
        """Price table rows price_model_N / price_in_N / price_out_N (blank model = row removed), or legacy JSON."""
        from ..metrics import with_builtin_prices
        if not any(k.startswith("price_model_") for k in form.keys()):
            prices = Web.jfield(form, "model_prices", "Model prices", {})
            if not isinstance(prices, dict) or not all(
                    isinstance(v, dict) and isinstance(v.get("input_per_mtok"), (int, float)) for v in prices.values()):
                raise SwitchboardError('Model prices must look like {"model": {"input_per_mtok": 3.0}}.')
            return prices
        out: dict[str, dict] = {}
        rows = sorted({k.rsplit("_", 1)[1] for k in form.keys() if k.startswith("price_model_")}, key=int)
        for i in rows:
            model = (form.get(f"price_model_{i}") or "").strip().lower()
            if not model:
                continue
            entry = {}
            for key, field in (("in", "input_per_mtok"), ("out", "output_per_mtok"), ("cache", "cache_read_per_mtok")):
                raw = (form.get(f"price_{key}_{i}") or "").strip()
                if raw:
                    try:
                        entry[field] = float(raw)
                    except ValueError:
                        raise SwitchboardError(f"Price for {model} must be a number.") from None
            if "input_per_mtok" not in entry:
                raise SwitchboardError(f"{model} needs an input price.")
            out[model] = entry
        if form.get("restore_prices") == "on":
            return with_builtin_prices(out)
        if not out:
            raise SwitchboardError("Keep at least one model in the price table.")
        return out

    async def save_settings(self, request: Request, form) -> Response:
        from ..policy import Policy
        policy = self.policy_from(form) or {}
        Policy.merge(policy)
        prices = self.prices_from(form)
        model = (form.get("cost_model") or "").strip() or None
        if model is not None and model not in prices:
            raise SwitchboardError(f"Cost model must be one of {sorted(prices)}.")
        self.repo.set_setting("policy", policy, ACTOR)
        self.repo.set_setting("model_prices", prices, ACTOR)
        self.repo.set_setting("cost_model", model, ACTOR)
        return RedirectResponse("/settings", 303)

    def routes(self) -> list:
        p = self.page
        return [
            Route("/login", self.login_page, methods=["GET"]),
            Route("/login", self.login, methods=["POST"]),
            Route("/logout", p(self.logout, True), methods=["POST"]),
            Route("/cases", p(self.cases), methods=["GET"]),
            Route("/cases", p(self.create_case, True), methods=["POST"]),
            Route("/cases/{cid}", p(self.case), methods=["GET"]),
            Route("/cases/{cid}/settings", p(self.case_settings, True), methods=["POST"]),
            Route("/cases/{cid}/purge", p(self.purge_case, True), methods=["POST"]),
            Route("/cases/{cid}/close", p(self.close_case, True), methods=["POST"]),
            Route("/cases/{cid}/connections", p(self.create_connection, True), methods=["POST"]),
            Route("/cases/{cid}/connections/{name}", p(self.connection), methods=["GET"]),
            Route("/cases/{cid}/connections/{name}", p(self.update_connection, True), methods=["POST"]),
            Route("/cases/{cid}/connections/{name}/credential", p(self.credential, True), methods=["POST"]),
            Route("/cases/{cid}/connections/{name}/credential/delete", p(self.delete_credential, True), methods=["POST"]),
            Route("/cases/{cid}/connections/{name}/browser-login", p(self.start_browser_login, True), methods=["POST"]),
            Route("/browser-login/{ticket}", self.browser_login_info, methods=["GET"]),
            Route("/browser-login/{ticket}", self.browser_login_done, methods=["POST"]),
            Route("/cases/{cid}/connections/{name}/probe", p(self.probe, True), methods=["POST"]),
            Route("/cases/{cid}/keys", p(self.keys), methods=["GET"]),
            Route("/cases/{cid}/keys", p(self.create_key, True), methods=["POST"]),
            Route("/cases/{cid}/keys/{kid:int}/revoke", p(self.revoke_key, True), methods=["POST"]),
            Route("/settings", p(self.settings), methods=["GET"]),
            Route("/settings", p(self.save_settings, True), methods=["POST"]),
            Mount("/static", StaticFiles(directory=str(HERE / "static")), name="static"),
        ]


def build(state) -> Starlette:
    web = Web(state)
    from .views import Views
    hosts = [h.strip("[]") for h in state.settings.allowed_hosts]
    return Starlette(routes=Views(web).routes() + web.routes(),
                     middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=hosts)])
