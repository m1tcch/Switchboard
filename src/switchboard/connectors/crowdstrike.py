"""CrowdStrike Falcon: Next-Gen SIEM (LogScale CQL) search jobs and read-only alert, host and case lookups.

Sign-in is an API client (OAuth2 client credentials); the 30-minute bearer token is minted here and cached in the
stored credential, like SecOps. Starting an NG-SIEM search needs the NGSIEM *write* scope, which also covers lookup
uploads and parser or dashboard changes, so the scope cannot make the client read-only: the allow-list below names
the exact method, path and body keys Switchboard may send, and everything else is refused.
Sources: developer.crowdstrike.com api-reference (StartSearchV1, GetSearchStatusV1, StopSearchV1, alerts, hosts)
and FalconPy's endpoint tables, read 2027-01-01. The Incidents API is decommissioned; cases replace it.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx

from .. import caller
from ..util import AuthRequired, Refused, SwitchboardError
from . import REGISTRY
from .base import AuthMaterial, Connector, Result, columns_of
from .elastic import flatten

TOKEN_TRANSPORT = None  # tests swap in a mock transport
POLL_SECONDS = 1.0
CLOUDS = {"us-1": "api.crowdstrike.com", "us-2": "api.us-2.crowdstrike.com", "us-3": "api.us-3.crowdstrike.com",
          "eu-1": "api.eu-1.crowdstrike.com", "us-gov-1": "api.laggar.gcw.crowdstrike.com",
          "us-gov-2": "api.us-gov-2.crowdstrike.mil"}
VIEWS = ("search-all", "investigate_view", "third-party", "falcon_for_it_view", "forensics_view", "saas_security_view",
         "audit_view", "falcon_idp_view", "fcs_cloud_logs")
_REPO = re.compile(r"[A-Za-z0-9_-]{1,64}")
_JOB = r"[A-Za-z0-9_.:-]{1,200}"
_JOBS = r"/humio/api/v1/repositories/[A-Za-z0-9_-]{1,64}/queryjobs"
START_KEYS = {"queryString", "start", "end", "isLive"}
# (method, path regex, route name, allowed query parameters, allowed body keys); every other call is refused
ROUTES = [
    ("POST", re.compile(_JOBS), "ngsiem.start", set(), START_KEYS),
    ("GET", re.compile(rf"{_JOBS}/{_JOB}"), "ngsiem.poll", set(), None),
    ("DELETE", re.compile(rf"{_JOBS}/{_JOB}"), "ngsiem.stop", set(), None),
    ("GET", re.compile(r"/alerts/queries/alerts/v2"), "alerts.query",
     {"filter", "q", "sort", "offset", "limit", "include_hidden"}, None),
    ("POST", re.compile(r"/alerts/entities/alerts/v2"), "alerts.get", set(), {"composite_ids", "include_hidden"}),
    ("GET", re.compile(r"/devices/queries/devices/v1"), "hosts.query", {"filter", "sort", "offset", "limit"}, None),
    ("POST", re.compile(r"/devices/entities/devices/v2"), "hosts.get", set(), {"ids"}),
    ("GET", re.compile(r"/cases/queries/cases/v1"), "cases.query", {"filter", "sort", "offset", "limit"}, None),
    ("POST", re.compile(r"/cases/entities/cases/v2"), "cases.get", set(), {"ids"}),
]
# lookup tool: (ids path, entities path, body key for ids, allowed args besides limit, max limit)
LOOKUPS = {"alerts": ("/alerts/queries/alerts/v2", "/alerts/entities/alerts/v2", "composite_ids", {"filter", "q", "sort"}, 1000),
           "hosts": ("/devices/queries/devices/v1", "/devices/entities/devices/v2", "ids", {"filter", "sort"}, 5000),
           "cases": ("/cases/queries/cases/v1", "/cases/entities/cases/v2", "ids", {"filter", "sort"}, 1000)}


def _errors(data: Any) -> str:
    errs = data.get("errors") if isinstance(data, dict) else None
    if errs:
        return "; ".join(str(e.get("message", e)) if isinstance(e, dict) else str(e) for e in errs)[:1500]
    return str(data)[:1500]


class CrowdStrikeConnector(Connector):
    platform = "crowdstrike"
    auth_methods = ("oauth_client",)
    tools = {
        "alerts": "Falcon alerts (detections): args {filter? (FQL, e.g. severity:>=70+status:'new'), q?, sort?, "
                  "limit? 1-1000, default 100}",
        "hosts": "Hosts (sensors): args {filter? (FQL, e.g. hostname:'dc01'), sort?, limit? 1-5000, default 100}",
        "cases": "Cases (replacing incidents): args {filter?, sort?, limit? 1-1000, default 100}",
    }
    languages = ("CrowdStrike Query Language (CQL, LogScale) over Next-Gen SIEM, e.g. #event_simpleName=ProcessRollup2 "
                 "CommandLine=/-enc/i | groupBy(ComputerName). options.repository picks the view (default from the "
                 "connection, usually search-all; describe 'repositories' lists them). Free-text searches with no field "
                 "comparison need the analyst's approval.")
    examples = (
        {"purpose": "Encoded PowerShell launches", "query": "#event_simpleName=ProcessRollup2 FileName=/powershell/i "
                                                            "CommandLine=/-e(nc|ncodedcommand)?\\s/i"},
        {"purpose": "Logons to a host", "query": "#event_simpleName=UserLogon ComputerName=dc01 "
                                                 "| table([@timestamp, UserName, LogonType, RemoteAddressIP4])"},
        {"purpose": "DNS lookups for a domain", "query": "#event_simpleName=DnsRequest DomainName=/evil\\.example$/i "
                                                         "| groupBy([ComputerName, DomainName])"},
        {"purpose": "Shadow copy deletion", "query": "#event_simpleName=ProcessRollup2 CommandLine=/vssadmin.+delete/i"},
    )
    config_fields = (
        {"name": "cloud", "label": "Falcon cloud", "type": "select", "default": "us-1",
         "options": [(k, f"{k} ({v})") for k, v in CLOUDS.items()]},
        {"name": "repository", "label": "Default NG-SIEM repository (view)", "default": "search-all",
         "help": "search-all covers Falcon and third-party data; investigate_view is the Falcon EDR event search."},
        {"name": "member_cid", "label": "Member CID (MSSP only, optional)", "placeholder": "child customer id"},
        {"name": "timeout_seconds", "label": "HTTP timeout (seconds)", "type": "number", "default": 120},
    )

    # ------------------------------------------------------------------ config
    def validate_config(self, config: dict) -> dict:
        cloud = config.get("cloud") or "us-1"
        if cloud not in CLOUDS:
            raise SwitchboardError(f"cloud must be one of {sorted(CLOUDS)}")
        repo = (config.get("repository") or "search-all").strip()
        if not _REPO.fullmatch(repo):
            raise SwitchboardError("repository must be a view name such as search-all")
        member = (config.get("member_cid") or "").strip() or None
        if member and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", member):
            raise SwitchboardError("member_cid must be a customer id (letters, digits, -)")
        return {"cloud": cloud, "repository": repo, "member_cid": member,
                "timeout_seconds": float(config.get("timeout_seconds") or 120)}

    def base_hosts(self, config: dict) -> set[str]:
        return {CLOUDS[config["cloud"]]}

    def instance_key(self, config: dict) -> str | None:
        # api.crowdstrike.com serves every customer; the rate limit is per CID, known here only as member_cid
        return f"crowdstrike:{config['cloud']}:{config['member_cid']}" if config.get("member_cid") else None

    @staticmethod
    def _url(cfg: dict, path: str) -> str:
        return f"https://{CLOUDS[cfg['cloud']]}{path}"

    # ------------------------------------------------------------------ read-only allow-list
    def check_http(self, method: str, url: str, params: dict | None, body: Any) -> str:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise Refused("allowlist", f"only https is allowed ({url})")
        if any(unquote(seg) in (".", "..") for seg in parts.path.split("/")):
            raise Refused("allowlist", f"path segments . and .. are not allowed ({parts.path})")
        if parts.query:
            raise Refused("allowlist", "query strings must be passed as checked parameters, not in the URL")
        for m, rx, name, allowed_params, allowed_body in ROUTES:
            if m != method.upper() or not rx.fullmatch(parts.path):
                continue
            extra = set(params or {}) - allowed_params
            if extra:
                raise Refused("allowlist", f"parameter(s) {sorted(extra)} are not allowed on {name}")
            if allowed_body is None:
                if body is not None:
                    raise Refused("allowlist", f"{name} takes no body")
            elif not isinstance(body, dict) or set(body) - allowed_body:
                raise Refused("allowlist", f"{name} accepts only body keys {sorted(allowed_body)}")
            if name == "ngsiem.start" and body.get("isLive"):
                raise Refused("allowlist", "live (continuously running) searches are not allowed")
            return name
        raise Refused("allowlist", f"{method.upper()} {parts.path} is not an allowed read-only operation")

    def check_query(self, query: str, options: dict) -> None:
        if not (query or "").strip():
            raise Refused("guard", "the query is empty")
        if len(query) > 50_000:
            raise Refused("guard", "the query is longer than 50,000 characters")
        extra = set(options or {}) - {"repository"}
        if extra:
            raise Refused("guard", f"option(s) {sorted(extra)} are not supported; only repository")
        repo = (options or {}).get("repository")
        if repo is not None and not _REPO.fullmatch(str(repo)):
            raise Refused("guard", "options.repository must be a view name such as search-all")

    def is_costly(self, ctx, query: str, options: dict) -> bool:
        # no field comparison = free text over every event in range, the heaviest search on a shared tenant
        bare = re.sub(r'"(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/', "", query or "")
        return not re.search(r"[=<>]", bare)

    # ------------------------------------------------------------------ calls
    def _call(self, ctx, method: str, path: str, params: dict | None = None, json: Any = None) -> Any:
        r = ctx.http(method, self._url(ctx.connection["config"], path), params=params, json=json)
        try:
            data = r.json() if r.content else {}
        except ValueError:
            data = {"errors": [{"message": r.text[:500]}]}
        if r.status_code >= 400:
            raise SwitchboardError(f"CrowdStrike returned HTTP {r.status_code}: {_errors(data)}")
        return data

    def run_query(self, ctx, query: str, tr, options: dict) -> Result:
        cfg = ctx.connection["config"]
        jobs = f"/humio/api/v1/repositories/{(options or {}).get('repository') or cfg['repository']}/queryjobs"
        job = self._call(ctx, "POST", jobs, json={"queryString": query, "start": int(tr.start.timestamp() * 1000),
                                                  "end": int(tr.end.timestamp() * 1000), "isLive": False})
        jid = job.get("id") if isinstance(job, dict) else None
        if not jid or not re.fullmatch(_JOB, str(jid)):
            raise SwitchboardError(f"CrowdStrike did not return a search id: {_errors(job)}")
        try:
            while True:
                data = self._call(ctx, "GET", f"{jobs}/{jid}")
                if data.get("cancelled"):
                    raise SwitchboardError("CrowdStrike cancelled the search (limits reached or stopped elsewhere)")
                if data.get("done"):
                    break
                after = (data.get("metaData") or {}).get("pollAfter") or 0
                ctx.sleep(max(POLL_SECONDS, min(float(after) / 1000, 5.0)))
        finally:
            try:  # release the job on the tenant whether it finished or failed
                self._call(ctx, "DELETE", f"{jobs}/{jid}")
            except SwitchboardError:
                pass
        meta = data.get("metaData") or {}
        rows = [flatten(e) for e in data.get("events") or []]
        cols = [c for c in meta.get("fieldOrder") or [] if isinstance(c, str)] or columns_of(rows)
        stats = {k: meta.get(k) for k in ("eventCount", "processedEvents", "processedBytes", "isAggregate")}
        warn = [w.get("message", w) if isinstance(w, dict) else w for w in data.get("warnings") or []]
        return Result(cols, rows, {"job": jid, "metaData": meta}, {"job": jid, **stats, **({"warnings": warn} if warn else {})})

    def describe(self, ctx, what: str, options: dict) -> Result:
        if what == "repositories":
            rows = [{"repository": v, "default": v == ctx.connection["config"]["repository"]} for v in VIEWS]
            return Result(["repository", "default"], rows, {"note": "which views work depends on the subscription"})
        raise SwitchboardError("CrowdStrike can describe: repositories. Use the alerts, hosts and cases lookups for "
                               "Falcon records.")

    def lookup(self, ctx, tool: str, args: dict) -> Result:
        if tool not in LOOKUPS:
            raise SwitchboardError(f"CrowdStrike has no lookup {tool!r}; available: {sorted(LOOKUPS)}")
        ids_path, ent_path, key, allowed, most = LOOKUPS[tool]
        args = dict(args or {})
        extra = set(args) - allowed - {"limit"}
        if extra:
            raise SwitchboardError(f"{tool} accepts {sorted(allowed | {'limit'})}; not {sorted(extra)}")
        limit = args.pop("limit", 100)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= most:
            raise SwitchboardError(f"limit must be a whole number from 1 to {most}")
        if any(not isinstance(v, str) or len(v) > 4000 for v in args.values()):
            raise SwitchboardError("filter, q and sort must be text (FQL) under 4,000 characters")
        ids = self._call(ctx, "GET", ids_path, {**args, "limit": limit}).get("resources") or []
        rows: list[dict] = []
        for i in range(0, len(ids), 500):
            got = self._call(ctx, "POST", ent_path, json={key: ids[i:i + 500]}).get("resources") or []
            rows += [flatten(x) for x in got]
        return Result(columns_of(rows), rows, {"ids": len(ids)})

    # ------------------------------------------------------------------ auth
    def sign_in_fields(self, method: str) -> list[dict]:
        return [{"name": "client_id", "label": "API client ID", "secret": False},
                {"name": "client_secret", "label": "API client secret", "secret": True}]

    def _mint(self, cred: dict, connection: dict) -> dict:
        cfg = connection["config"]
        form = {"client_id": cred["client_id"], "client_secret": cred["client_secret"],
                **({"member_cid": cfg["member_cid"]} if cfg.get("member_cid") else {})}
        ua = caller.headers(connection.get("caller"))["User-Agent"]
        try:
            with httpx.Client(transport=TOKEN_TRANSPORT, timeout=30, headers={"User-Agent": ua}) as c:
                r = c.post(self._url(cfg, "/oauth2/token"), data=form)
        except httpx.HTTPError as e:
            raise SwitchboardError(f"Could not reach CrowdStrike sign-in: {type(e).__name__}") from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code not in (200, 201) or not body.get("access_token"):
            raise AuthRequired(f"CrowdStrike sign-in failed (HTTP {r.status_code}): {_errors(body)}")
        return {**cred, "access_token": body["access_token"], "scope": body.get("scope") or None,
                "expires_at": time.time() + int(body.get("expires_in") or 1799)}

    def auth(self, cred: dict, connection: dict, resource: str | None = None) -> AuthMaterial:
        updated = None
        if not cred.get("access_token") or float(cred.get("expires_at") or 0) < time.time() + 120:
            cred = updated = self._mint(cred, connection)
        return AuthMaterial({"Authorization": f"Bearer {cred['access_token']}"}, updated_secret=updated)

    def refresh(self, cred: dict, connection: dict, http) -> dict | None:
        return self._mint(cred, connection)

    def sign_in(self, connection: dict, method: str, inputs: dict, http) -> dict:
        if method != "oauth_client":
            raise SwitchboardError(f"Unknown sign-in method {method!r}")
        cid, sec = (inputs.get("client_id") or "").strip(), (inputs.get("client_secret") or "").strip()
        if not cid or not sec:
            raise SwitchboardError("Enter the API client ID and secret.")
        return self._mint({"type": "oauth_client", "client_id": cid, "client_secret": sec}, connection)  # proves it now

    def probe(self, ctx) -> dict:
        cred = ctx.repo.get_credential(ctx.connection["id"]) if hasattr(ctx, "repo") else None
        secret = (cred or {}).get("secret") or {}
        scopes = [s for s in re.split(r"[\s,]+", secret.get("scope") or "") if s]
        writes = [s for s in scopes if "write" in s.lower() and not s.lower().startswith("ngsiem")]
        return {"write_capable": True if writes else None, "identity": secret.get("client_id"),
                "detail": (f"API client has write scopes: {', '.join(writes)}. " if writes else "")
                + "NG-SIEM searches need the NGSIEM write scope; Switchboard only sends search start, poll and stop, "
                  "and alert, host and case reads. Keep other scopes read-only."}


REGISTRY["crowdstrike"] = CrowdStrikeConnector()
