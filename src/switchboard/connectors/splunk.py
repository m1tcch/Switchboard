"""Splunk connector: REST API (management port, token / username-password) or Splunk Web (browser cookie).

Every search runs as a search job: create → poll → page results, and the job is cancelled if Switchboard
gives up on it. SPL is checked twice: statically before approval, and after Splunk's own parser has expanded
macros, so a macro cannot smuggle in a write command.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, columns_of

POLL_SECONDS = (0.5, 1.0, 2.0, 3.0)
PAGE = 50_000  # Splunk's default maxresultrows per results request

# Commands that write (indexes, lookups, files, models), send data out, run code, or call arbitrary REST.
BLOCKED = {"collect", "mcollect", "meventcollect", "tscollect", "summaryindex", "outputlookup", "outputcsv",
           "outputtext", "sendemail", "sendalert", "sendresults", "delete", "script", "run", "runshellscript",
           "dump", "rest", "savedsearch", "dbxquery", "dbxoutput", "fit", "deletemodel", "curl", "crawl", "input"}
_STR = re.compile(r'"(?:[^"\\]|\\.)*"')
_CMD = re.compile(r"[|\[]\s*([A-Za-z_]\w*)")
TIME_OVERRIDE = re.compile(r"(?<![\w.])(earliest|latest|_index_earliest|_index_latest|starttime|endtime|starttimeu|"
                           r"endtimeu)\s*=", re.IGNORECASE)
_NAME = re.compile(r"^[A-Za-z0-9_*:.-]{1,128}$")

_WEB = re.compile(r"^/[A-Za-z]{2}-[A-Za-z]{2}/splunkd/__raw(?=/services/)")
_SID = r"[A-Za-z0-9_.:@-]+"
GET_ROUTES = [(re.compile(p), n) for p, n in [
    (rf"/services/search/(v2/)?jobs/{_SID}", "job.status"),
    (rf"/services/search/(v2/)?jobs/{_SID}/results", "job.results"),
    (r"/services/search/(v2/)?parser", "parser"),
    (r"/services/data/indexes", "indexes"),
    (r"/services/authentication/current-context", "whoami"),
]]
JOB_CREATE = re.compile(r"/services/search/(v2/)?jobs")
JOB_CONTROL = re.compile(rf"/services/search/(v2/)?jobs/{_SID}/control")
JOB_KEYS = {"search", "earliest_time", "latest_time", "exec_mode", "output_mode"}
WRITE_CAPS = {"admin_all_objects", "delete_by_keyword", "can_delete", "indexes_edit", "run_collect", "run_mcollect",
              "output_file", "change_authentication", "run_sendalert", "run_dump"}


def _strip_strings(spl: str) -> str:
    return _STR.sub('""', spl)


def normalize(spl: str) -> str:
    s = (spl or "").strip()
    return s if s.startswith("|") or re.match(r"(?i)search\b", s) else f"search {s}"


def commands(spl: str) -> list[str]:
    """Every command name in the SPL, subsearches included (quoted strings ignored)."""
    s = _strip_strings(spl).strip()
    names = [] if s.startswith("|") else ["search"]
    return names + [m.group(1) for m in _CMD.finditer(s)]


def check_spl(spl: str) -> None:
    if not (spl or "").strip():
        raise Refused("guard", "the SPL is empty")
    bad = sorted({c.lower() for c in commands(spl)} & BLOCKED)
    if bad:
        raise Refused("guard", f"SPL command(s) {bad} can write data, send it out or run code; "
                               "Switchboard only runs read-only searches")
    if TIME_OVERRIDE.search(_strip_strings(spl)):
        raise Refused("time_range", "set the time with time_from/time_to, not earliest=/latest= inside the SPL")


def _command_names(obj: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(obj, dict):
        if isinstance(obj.get("command"), str):
            out.add(obj["command"].lower())
        for v in obj.values():
            out |= _command_names(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= _command_names(v)
    return out


def _messages(data: Any) -> str:
    msgs = data.get("messages") if isinstance(data, dict) else None
    return "; ".join(str(m.get("text")) for m in msgs or [] if isinstance(m, dict)) or json.dumps(data)[:1500]


class SplunkConnector(Connector):
    platform = "splunk"
    auth_methods = ("token", "basic", "session_cookie")
    languages = ("SPL. A bare search gets 'search' prepended; generating commands start with '|'. Set the time with "
                 "time_from/time_to (earliest=/latest= in the SPL are refused). Write, export and REST commands "
                 "(collect, outputlookup, sendemail, delete, rest, ...) are refused. Searches without an index= "
                 "(or index=*) need the analyst's approval.")
    config_fields = (
        {"name": "url", "label": "URL", "required": True, "placeholder": "https://splunk.example.com:8089",
         "help": "REST API (management port, usually 8089), or Splunk Web (usually 8000) for cookie sign-in."},
        {"name": "mode", "label": "Connect through", "type": "select", "default": "rest",
         "options": [("rest", "REST API (token or username/password)"), ("web", "Splunk Web (browser session cookie)")]},
        {"name": "locale", "label": "Splunk Web locale", "default": "en-US", "help": "Splunk Web mode only."},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True},
        {"name": "ca_cert", "label": "CA bundle path (optional)", "placeholder": "/certs/splunk-ca.pem"},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 120},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        url = (config.get("url") or "").strip().rstrip("/")
        if not re.match(r"^https://[^\s/?#]+$", url):
            raise SwitchboardError("url must look like https://host[:port] (no path)")
        mode = config.get("mode") or "rest"
        if mode not in ("rest", "web"):
            raise SwitchboardError("mode must be 'rest' or 'web'")
        locale = (config.get("locale") or "en-US").strip()
        if not re.match(r"^[A-Za-z]{2}-[A-Za-z]{2}$", locale):
            raise SwitchboardError("locale must look like en-US")
        return {"url": url, "mode": mode, "locale": locale, "verify_tls": bool(config.get("verify_tls", True)),
                "ca_cert": config.get("ca_cert") or None,
                "timeout_seconds": float(config.get("timeout_seconds") or 120)}

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        path = _WEB.sub("", parts.path.rstrip("/"))
        method = method.upper()
        if method == "GET":
            for rx, name in GET_ROUTES:
                if rx.fullmatch(path):
                    return name
        elif method == "POST" and JOB_CREATE.fullmatch(path):
            b = body if isinstance(body, dict) else {}
            extra = set(b) - JOB_KEYS
            if extra:
                raise Refused("allowlist", f"search job parameter(s) {sorted(extra)} are not allowed")
            check_spl(str(b.get("search") or ""))
            return "job.create"
        elif method == "POST" and JOB_CONTROL.fullmatch(path):
            b = body if isinstance(body, dict) else {}
            if b.get("action") != "cancel" or set(b) - {"action", "output_mode"}:
                raise Refused("allowlist", "a search job may only be cancelled")
            return "job.cancel"
        raise Refused("allowlist", f"{method} {path} is not an allowed read-only operation")

    def check_query(self, query: str, options: dict) -> None:
        check_spl(normalize(query))

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        s = _strip_strings(normalize(query))
        if s.startswith("|"):
            return False  # generating commands (tstats, inputlookup, metadata) do not scan raw events
        lead = s.split("|", 1)[0]
        if re.search(r"(?i)\bindex\s+in\s*\(", lead):
            return False
        values = re.findall(r'(?i)\bindex\s*=\s*"?([^\s"|)]+)', lead)
        return not values or all(v == "*" for v in values)

    # ------------------------------------------------------------------ transport
    @staticmethod
    def _base(cfg: dict) -> str:
        web = f"/{cfg['locale']}/splunkd/__raw" if cfg["mode"] == "web" else ""
        return f"{cfg['url']}{web}/services"

    def _call(self, ctx, method: str, path: str, params: dict | None = None, data: dict | None = None) -> Any:
        url = self._base(ctx.connection["config"]) + path
        if method == "POST":
            r = ctx.http("POST", url, data={**(data or {}), "output_mode": "json"})
        else:
            r = ctx.http("GET", url, params={**(params or {}), "output_mode": "json"})
        try:
            out = r.json()
        except ValueError:
            out = {"_non_json_body": r.text[:2000]}
        if r.status_code >= 400:
            raise SwitchboardError(f"Splunk returned HTTP {r.status_code}: {_messages(out)}")
        return out

    def _parser_check(self, ctx, spl: str) -> None:
        """Re-check the SPL after Splunk expands its macros. Without the parser, macros are refused."""
        try:
            parsed = self._call(ctx, "GET", "/search/v2/parser", {"q": spl, "parse_only": "t"})
        except (AuthRequired, Refused):
            raise
        except SwitchboardError as e:
            if "`" in _strip_strings(spl):
                raise Refused("guard", f"the SPL uses macros, and Splunk's parser could not expand them to check "
                                       f"them ({str(e)[:200]}); write the search without macros") from None
            return
        bad = sorted(_command_names(parsed) & BLOCKED)
        if bad:
            raise Refused("guard", f"after macro expansion the SPL runs {bad}, which can write data or send it out")
        if TIME_OVERRIDE.search(json.dumps(parsed)):
            raise Refused("time_range", "after macro expansion the SPL sets earliest=/latest=; use time_from/time_to")

    def _job(self, ctx, spl: str, earliest: str, latest: str) -> Result:
        created = self._call(ctx, "POST", "/search/v2/jobs", data={
            "search": spl, "earliest_time": earliest, "latest_time": latest, "exec_mode": "normal"})
        sid = created.get("sid") if isinstance(created, dict) else None
        if not sid:
            raise SwitchboardError(f"Splunk did not return a search id: {_messages(created)}")
        q = quote(str(sid), safe="")
        try:
            content = self._wait(ctx, q)
            rows, fields = self._results(ctx, q, int(content.get("resultCount") or 0))
        except BaseException:
            self._cancel(ctx, q)  # never leave a search running on the customer's Splunk
            raise
        stats = {k: content.get(k) for k in ("eventCount", "resultCount", "scanCount", "runDuration", "diskUsage",
                                              "dispatchState")}
        return Result(fields or columns_of(rows), rows, {"sid": sid, "job": content}, {"sid": sid, **stats})

    def _wait(self, ctx, sid: str) -> dict:
        i = 0
        while True:
            content = (self._call(ctx, "GET", f"/search/jobs/{sid}").get("entry") or [{}])[0].get("content") or {}
            if content.get("dispatchState") == "FAILED" or content.get("isFailed"):
                raise SwitchboardError(f"Splunk search failed: {_messages(content)}")
            if content.get("isDone"):
                return content
            ctx.sleep(POLL_SECONDS[min(i, len(POLL_SECONDS) - 1)])
            i += 1

    def _results(self, ctx, sid: str, total: int) -> tuple[list[dict], list[str]]:
        rows: list[dict] = []
        fields: list[str] = []
        while True:
            page = self._call(ctx, "GET", f"/search/v2/jobs/{sid}/results", {"count": PAGE, "offset": len(rows)})
            got = page.get("results") or []
            fields = fields or [f["name"] if isinstance(f, dict) else str(f) for f in page.get("fields") or []]
            rows += got
            if not got or len(rows) >= total:
                return rows, fields

    def _cancel(self, ctx, sid: str) -> None:
        try:
            self._call(ctx, "POST", f"/search/jobs/{sid}/control", data={"action": "cancel"})
        except Exception:
            pass  # best effort: the original error is what matters

    # ------------------------------------------------------------------ queries
    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        spl = normalize(query)
        check_spl(spl)
        self._parser_check(ctx, spl)
        return self._job(ctx, spl, str(int(tr.start.timestamp())), str(int(tr.end.timestamp())))

    def describe(self, ctx, what: str, options: dict) -> Result:
        if what == "indexes":
            data = self._call(ctx, "GET", "/data/indexes", {"count": 0})
            keys = ("totalEventCount", "currentDBSizeMB", "minTime", "maxTime", "datatype", "disabled")
            rows = [{"name": e.get("name"), **{k: (e.get("content") or {}).get(k) for k in keys}}
                    for e in data.get("entry") or []]
            return Result(["name", *keys], rows, data)
        index = str(options.get("index") or "*")
        if not _NAME.match(index):
            raise SwitchboardError("options.index has invalid characters")
        if what == "sourcetypes":
            return self._job(ctx, f"| metadata type=sourcetypes index={index}", "-30d", "now")
        if what == "fields":
            st = options.get("sourcetype")
            if st and not _NAME.match(str(st)):
                raise SwitchboardError("options.sourcetype has invalid characters")
            spl = f"search index={index}{f' sourcetype={st}' if st else ''} | head 1000 | fieldsummary maxvals=3"
            return self._job(ctx, spl, "-24h", "now")
        raise SwitchboardError("describe accepts 'indexes', 'sourcetypes' or 'fields' (options.index, "
                               "options.sourcetype) for Splunk.")

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        return {
            "token": [{"name": "token", "label": "Splunk authentication token", "secret": True}],
            "basic": [{"name": "username", "label": "Username", "secret": False},
                      {"name": "password", "label": "Password", "secret": True},
                      {"name": "store_password", "label": "Keep the password instead of a session key (yes/no)",
                       "secret": False}],
            "session_cookie": [{"name": "cookie", "label": "Cookie header copied from your browser (DevTools → "
                                                         "Network → any Splunk request → Cookie)", "secret": True}],
        }.get(method, [])

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        t = cred.get("type")
        if t == "token":
            return AuthMaterial({"Authorization": f"Bearer {cred['value']}"})
        if t == "session_key":
            return AuthMaterial({"Authorization": f"Splunk {cred['value']}"})
        if t == "basic":
            tok = base64.b64encode(f"{cred['username']}:{cred['password']}".encode()).decode()
            return AuthMaterial({"Authorization": f"Basic {tok}"})
        if t == "cookie":
            return AuthMaterial({"Cookie": cred["cookie"], "X-Splunk-Form-Key": cred["form_key"],
                                 "X-Requested-With": "XMLHttpRequest"})
        raise AuthRequired(f"Unknown Splunk credential type {t!r}; sign in again.")

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        cfg = connection["config"]
        if method == "token":
            tok = (inputs.get("token") or "").strip()
            if not tok:
                raise SwitchboardError("Paste the Splunk authentication token.")
            if cfg["mode"] == "web":
                raise SwitchboardError("Tokens work against the REST API: set 'Connect through' to REST API.")
            return {"type": "token", "value": tok}
        if method == "session_cookie":
            if cfg["mode"] != "web":
                raise SwitchboardError("Cookie sign-in needs 'Connect through' set to Splunk Web.")
            cookie = re.sub(r"(?i)^cookie:\s*", "", (inputs.get("cookie") or "").strip())
            m = re.search(r"splunkweb_csrf_token_\d+=([^;\s]+)", cookie)
            if not m:
                raise SwitchboardError("The cookie must include splunkweb_csrf_token_<port>; copy the whole Cookie "
                                       "header from a request to Splunk Web.")
            return {"type": "cookie", "cookie": cookie, "form_key": m.group(1), "obtained_at": int(time.time())}
        if method == "basic":
            if cfg["mode"] == "web":
                raise SwitchboardError("In Splunk Web mode, sign in with the session cookie. Username/password "
                                       "uses the REST API (usually port 8089).")
            user, pw = inputs.get("username") or "", inputs.get("password") or ""
            if not user or not pw:
                raise SwitchboardError("Username and password are required.")
            r = http.post(f"{cfg['url']}/services/auth/login",
                          data={"username": user, "password": pw, "output_mode": "json"})
            if r.status_code == 401:
                raise SwitchboardError("Username/password rejected (401).")
            if r.status_code != 200:
                raise SwitchboardError(f"Splunk login failed (HTTP {r.status_code}).")
            try:
                key = r.json().get("sessionKey")
            except ValueError:
                key = None
            if not key:
                raise SwitchboardError("Splunk login returned no session key.")
            if str(inputs.get("store_password", "")).lower() in ("yes", "true", "1", "on"):
                return {"type": "basic", "username": user, "password": pw}
            return {"type": "session_key", "value": key, "username": user}
        raise SwitchboardError(f"Unknown sign-in method {method!r}")

    def probe(self, ctx) -> dict:
        data = self._call(ctx, "GET", "/authentication/current-context")
        content = (data.get("entry") or [{}])[0].get("content") or {}
        caps = [str(c) for c in content.get("capabilities") or []]
        roles = [str(r) for r in content.get("roles") or []]
        write = sorted(c for c in caps if c in WRITE_CAPS or c.startswith("edit_"))
        return {"write_capable": bool(write) or bool({"admin", "sc_admin", "can_delete"} & set(roles)),
                "identity": content.get("username"),
                "detail": {"roles": roles, "capabilities": len(caps), "write_capabilities": write}}


REGISTRY["splunk"] = SplunkConnector()
