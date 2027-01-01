"""Cases, connections, credentials, agent keys, groups, notes and findings.

Every mutation is audited: case-scoped events on the case chain, configuration events also on the
server chain. Credentials go to the secret store; audit records carry only field names.
"""

from __future__ import annotations

import json
import re
import secrets as pysecrets
from datetime import datetime, timezone
from typing import Any

from . import connectors
from .db import next_id
from .util import NotFound, SwitchboardError, sha256_hex, utcnow

APPROVAL_MODES = ("manual", "batch", "auto")
HYPOTHESIS_STATUSES = ("open", "supported", "refuted", "inconclusive")
_CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_expiry(value: str | None) -> str | None:
    """'' clears; a bare date lasts to the end of that day (UTC); otherwise ISO 8601 with Z or an offset."""
    v = (value or "").strip()
    if not v:
        return None
    if _DATE.match(v):
        v += "T23:59:59Z"
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise SwitchboardError("Expiry must be a date (2027-03-01) or an ISO 8601 time with Z or an offset.") from None
    if d.tzinfo is None:
        raise SwitchboardError("Expiry needs Z or a UTC offset, or give a bare date.")
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


TLP = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")  # FIRST TLP 2.0
TLP_RULES = {"CLEAR": "may be shared without restriction",
             "GREEN": "may be shared within the wider community, not published",
             "AMBER": "share only within the client's organisation and its clients, on a need-to-know basis",
             "AMBER+STRICT": "share only within the client's organisation, on a need-to-know basis",
             "RED": "for the named recipients only; do not share it further"}


def marking(case: dict) -> str:
    return " · ".join(x for x in (f"TLP:{case['tlp']}" if case["tlp"] else "",
                                  "Legally privileged" if case["privileged"] else "") if x)


def handling(case: dict) -> str:
    """What the agent is told about the case's markings. Empty when the case has none."""
    parts = []
    if case["tlp"]:
        parts.append(f"This case is TLP:{case['tlp']}: {TLP_RULES[case['tlp']]}. Mark your report and every excerpt "
                     f"TLP:{case['tlp']}.")
    if case["privileged"]:
        parts.append("The work is legally privileged, done at the direction of counsel: head your report 'Privileged "
                     "& Confidential, prepared at the direction of counsel', keep it factual, and share it only as "
                     "counsel instructs.")
    if case["country"]:
        parts.append(f"The client's primary country is {case['country_name']} ({case['country']}).")
    return " ".join(parts)


_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _j(v: Any) -> str | None:
    return None if v is None else json.dumps(v, sort_keys=True)


def _uj(v: str | None, default: Any = None) -> Any:
    return default if v is None else json.loads(v)



MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@\[\]-]{1,100}$")


def check_model(model: str | None) -> str | None:
    """A model id as the agent reports it (e.g. claude-opus-5-5); used only to price cost estimates."""
    model = (model or "").strip() or None
    if model is not None and not MODEL_RE.match(model):
        raise SwitchboardError("model must be a model id such as claude-opus-5-5.")
    return model

class Repo:
    def __init__(self, db, secrets, auditor, evidence):
        self.db = db
        self.secrets = secrets
        self.auditor = auditor
        self.evidence = evidence

    # ------------------------------------------------------------------ audit
    def audit(self, case_id: str | None, action: str, actor: str, details: dict, server: bool = False):
        if case_id:
            self.auditor.for_case(case_id).append(action, actor, details)
        if server or not case_id:
            self.auditor.server().append(action, actor, {"case_id": case_id, **details})

    # ------------------------------------------------------------------ cases
    def create_case(self, case_id: str, title: str, approval_mode: str, actor: str) -> dict:
        if not _CASE_ID.match(case_id or ""):
            raise SwitchboardError("Case id may contain letters, digits, '_', '.', '-' (max 64).")
        if case_id.endswith("."):
            raise SwitchboardError("Case id must not end with '.' (Windows drops it from folder names).")
        if approval_mode not in APPROVAL_MODES:
            raise SwitchboardError(f"approval_mode must be one of {APPROVAL_MODES}")
        with self.db.tx() as c:
            same = c.execute("SELECT id FROM case_ WHERE lower(id)=lower(?)", (case_id,)).fetchone()
            if same:  # Windows and macOS folders ignore case: two such cases would share an evidence folder
                raise SwitchboardError(f"Case {same[0]} already exists.")
            c.execute("INSERT INTO case_(id, title, approval_mode, policy_json, status, created_at) "
                      "VALUES(?,?,?,?, 'open', ?)", (case_id, title, approval_mode, _j({}), utcnow()))
        self.audit(case_id, "case.created", actor, {"title": title, "approval_mode": approval_mode}, server=True)
        return self.get_case(case_id)

    def _case_row(self, r) -> dict:
        return {"id": r["id"], "title": r["title"], "approval_mode": r["approval_mode"],
                "policy": _uj(r["policy_json"], {}), "status": r["status"],
                "created_at": r["created_at"], "closed_at": r["closed_at"], "expires_at": r["expires_at"],
                "revoke": _uj(r["revoke_json"], []), "purged_at": r["purged_at"],
                "tlp": r["tlp"], "privileged": bool(r["privileged"]), "country": r["country"]}

    def _case_out(self, r) -> dict:
        from .countries import COUNTRIES
        c = self._case_row(r)
        c["country_name"] = COUNTRIES.get(c["country"]) if c["country"] else None
        c["marking"] = marking(c)
        return c

    def get_case(self, case_id: str) -> dict:
        r = self.db.conn.execute("SELECT * FROM case_ WHERE id=?", (case_id,)).fetchone()
        if r is None:
            raise NotFound(f"No case {case_id!r}.")
        return self._case_out(r)

    def list_cases(self) -> list[dict]:
        return [self._case_out(r) for r in self.db.conn.execute("SELECT * FROM case_ ORDER BY created_at")]

    def update_case(self, case_id: str, actor: str, *, title: str | None = None,
                    approval_mode: str | None = None, policy: dict | None = None,
                    expires_at: str | None = None, tlp: str | None = None, privileged: bool | None = None,
                    country: str | None = None) -> dict:
        self.get_case(case_id)
        changes: dict[str, Any] = {}
        if tlp is not None:  # "" clears, like expires_at and country
            t = tlp.strip().upper().removeprefix("TLP:") or None
            if t and t not in TLP:
                raise SwitchboardError(f"TLP must be one of {', '.join(TLP)}, or blank.")
            changes["tlp"] = t
        if privileged is not None:
            changes["privileged"] = int(bool(privileged))
        if country is not None:
            from .countries import COUNTRIES
            cc = country.strip().upper() or None
            if cc and cc not in COUNTRIES:
                raise SwitchboardError("Country must be an ISO 3166-1 two-letter code, such as DE or NZ.")
            changes["country"] = cc
        if expires_at is not None:  # None: leave as is; "": clear
            changes["expires_at"] = parse_expiry(expires_at)
        if approval_mode is not None:
            if approval_mode not in APPROVAL_MODES:
                raise SwitchboardError(f"approval_mode must be one of {APPROVAL_MODES}")
            changes["approval_mode"] = approval_mode
        if title is not None:
            changes["title"] = title
        if policy is not None:
            from .policy import Policy
            Policy.merge(policy)  # validates keys
            changes["policy_json"] = _j(policy)
        if changes:
            with self.db.tx() as c:
                for k, v in changes.items():
                    c.execute(f"UPDATE case_ SET {k}=? WHERE id=?", (v, case_id))
            self.audit(case_id, "case.updated", actor, {k.replace("_json", ""): v for k, v in changes.items()},
                       server=True)
        return self.get_case(case_id)

    def close_case(self, case_id: str, actor: str) -> list[dict]:
        """Close the case, delete every stored sign-in and revoke its agent keys. Returns what the customer should
        revoke on their side (API clients, tokens, sessions Switchboard was given)."""
        case = self.get_case(case_id)
        held = self.db.conn.execute(
            "SELECT c.id, c.name, c.platform, cr.method FROM connection c JOIN credential cr ON cr.connection_id=c.id "
            "WHERE c.case_id=? ORDER BY c.name", (case_id,)).fetchall()
        revoke = case["revoke"] + [{"connection": r["name"], "platform": r["platform"], "auth_method": r["method"]}
                                   for r in held]
        with self.db.tx() as c:
            for r in held:
                self.secrets.delete(f"cred:{r['id']}")
                c.execute("DELETE FROM credential WHERE connection_id=?", (r["id"],))
                c.execute("UPDATE connection SET status='needs_reauth', status_detail='case closed: sign-in deleted' "
                          "WHERE id=?", (r["id"],))
            keys = c.execute("UPDATE agent_key SET revoked_at=? WHERE case_id=? AND revoked_at IS NULL",
                             (utcnow(), case_id)).rowcount
            c.execute("UPDATE case_ SET status='closed', closed_at=COALESCE(closed_at, ?), revoke_json=? WHERE id=?",
                      (utcnow(), _j(revoke), case_id))
        if held:
            self.audit(case_id, "credentials.purged", actor, {"connections": [r["name"] for r in held]}, server=True)
        if keys:
            self.audit(case_id, "agent_keys.revoked", actor, {"count": keys}, server=True)
        self.audit(case_id, "case.closed", actor, {}, server=True)
        return revoke

    def purge_evidence(self, case_id: str, actor: str) -> int:
        """Delete a closed case's stored results and their key, once it has been exported since it closed. Query
        metadata, notes, groups and the audit log stay, so the chain of custody still reads end to end."""
        case = self.get_case(case_id)
        if case["status"] == "open":
            raise SwitchboardError("Close the case before purging its evidence.")
        twin = self.db.conn.execute("SELECT id FROM case_ WHERE id<>? AND lower(rtrim(id, '.'))=lower(rtrim(?, '.'))",
                                    (case_id, case_id)).fetchone()
        if twin:
            raise SwitchboardError(f"Case {twin[0]} shares this case's evidence folder on this system; purging would "
                                   "delete its evidence too. Purge by hand after checking the folder.")
        busy = self.db.conn.execute("SELECT COUNT(*) FROM query WHERE case_id=? AND status IN ('queued', 'running')",
                                    (case_id,)).fetchone()[0]
        if busy:
            raise SwitchboardError(f"{busy} queries of this case are still queued or running: wait for them, export "
                                   "again, then purge.")
        recs = self.auditor.for_case(case_id).read_all(verify=False)
        closed = max((i for i, r in enumerate(recs) if r["action"] == "case.closed"), default=-1)
        done = [r for r in recs[closed + 1:] if r["action"] == "case.export_completed"]
        last_result = self.db.conn.execute("SELECT MAX(finished_at) FROM query WHERE case_id=?", (case_id,)).fetchone()[0]
        if not done or (last_result and last_result > done[-1]["ts"]):
            raise SwitchboardError("Export the case after closing it (and after its last result), then purge: the "
                                   "export is the only copy left.")
        n = self.evidence.purge(case_id)
        with self.db.tx() as c:
            c.execute("UPDATE case_ SET purged_at=? WHERE id=?", (utcnow(), case_id))
        self.audit(case_id, "evidence.purged", actor, {"files": n}, server=True)
        return n

    def expire_cases(self) -> list[str]:
        """Close open cases whose expiry has passed, exactly as closing them by hand."""
        due = [r["id"] for r in self.db.conn.execute(
            "SELECT id FROM case_ WHERE status='open' AND expires_at IS NOT NULL AND expires_at <= ?",
            (utcnow()[:19] + "Z",))]
        for cid in due:
            self.close_case(cid, "system:expiry")
        return due

    # ------------------------------------------------------------------ connections
    def create_connection(self, case_id: str, name: str, platform: str, config: dict, auth_method: str,
                          actor: str, caller: dict | None = None, policy: dict | None = None,
                          approval_mode: str | None = None) -> dict:
        self.get_case(case_id)
        if not _NAME.match(name or ""):
            raise SwitchboardError("Connection name may contain letters, digits, '_', '.', '-' (max 64).")
        conn = connectors.get(platform)
        config = conn.validate_config(dict(config))
        if auth_method not in conn.auth_methods:
            raise SwitchboardError(f"{platform} supports auth methods {conn.auth_methods}, not {auth_method!r}.")
        if approval_mode is not None and approval_mode not in APPROVAL_MODES:
            raise SwitchboardError(f"approval_mode must be one of {APPROVAL_MODES}")
        if caller:
            from .caller import headers as caller_headers
            caller_headers(caller)  # validates
        if policy:
            from .policy import Policy
            Policy.merge(policy)
        with self.db.tx() as c:
            if c.execute("SELECT 1 FROM connection WHERE case_id=? AND name=?", (case_id, name)).fetchone():
                raise SwitchboardError(f"Connection {name!r} already exists in case {case_id}.")
            c.execute("INSERT INTO connection(case_id, name, platform, config_json, auth_method, caller_json, "
                      "policy_json, approval_mode, status, status_detail, created_at) "
                      "VALUES(?,?,?,?,?,?,?,?, 'needs_reauth', 'no credential yet', ?)",
                      (case_id, name, platform, _j(config), auth_method, _j(caller or {}), _j(policy or {}),
                       approval_mode, utcnow()))
        self.audit(case_id, "connection.created", actor,
                   {"name": name, "platform": platform, "config": config, "auth_method": auth_method,
                    "caller": caller or {}, "policy": policy or {}, "approval_mode": approval_mode}, server=True)
        return self.get_connection(case_id, name)

    def _conn_row(self, r) -> dict:
        cred = self.db.conn.execute("SELECT method, expires_at, obtained_by, obtained_at FROM credential "
                                    "WHERE connection_id=?", (r["id"],)).fetchone()
        return {"id": r["id"], "case_id": r["case_id"], "name": r["name"], "platform": r["platform"],
                "config": _uj(r["config_json"], {}), "auth_method": r["auth_method"],
                "caller": _uj(r["caller_json"], {}), "policy": _uj(r["policy_json"], {}),
                "approval_mode": r["approval_mode"], "probe": _uj(r["probe_json"]),
                "status": r["status"], "status_detail": r["status_detail"],
                "credential": dict(cred) if cred else None}

    def get_connection(self, case_id: str, name: str) -> dict:
        r = self.db.conn.execute("SELECT * FROM connection WHERE case_id=? AND name=?", (case_id, name)).fetchone()
        if r is None:
            raise NotFound(f"No connection {name!r} in this case.")
        return self._conn_row(r)

    def get_connection_by_id(self, conn_id: int) -> dict:
        r = self.db.conn.execute("SELECT * FROM connection WHERE id=?", (conn_id,)).fetchone()
        if r is None:
            raise NotFound(f"No connection id {conn_id}.")
        return self._conn_row(r)

    def list_connections(self, case_id: str) -> list[dict]:
        return [self._conn_row(r) for r in
                self.db.conn.execute("SELECT * FROM connection WHERE case_id=? ORDER BY name", (case_id,))]

    def update_connection(self, case_id: str, name: str, actor: str, *, config: dict | None = None,
                          caller: dict | None = None, policy: dict | None = None,
                          approval_mode: str | None = "__keep__", auth_method: str | None = None) -> dict:
        cur = self.get_connection(case_id, name)
        conn = connectors.get(cur["platform"])
        changes: dict[str, Any] = {}
        if config is not None:
            changes["config_json"] = _j(conn.validate_config(dict(config)))
        if caller is not None:
            from .caller import headers as caller_headers
            caller_headers(caller)
            changes["caller_json"] = _j(caller)
        if policy is not None:
            from .policy import Policy
            Policy.merge(policy)
            changes["policy_json"] = _j(policy)
        if approval_mode != "__keep__":
            if approval_mode is not None and approval_mode not in APPROVAL_MODES:
                raise SwitchboardError(f"approval_mode must be one of {APPROVAL_MODES}")
            changes["approval_mode"] = approval_mode
        if auth_method is not None:
            if auth_method not in conn.auth_methods:
                raise SwitchboardError(f"{cur['platform']} supports auth methods {conn.auth_methods}.")
            changes["auth_method"] = auth_method
        if changes:
            with self.db.tx() as c:
                for k, v in changes.items():
                    c.execute(f"UPDATE connection SET {k}=? WHERE id=?", (v, cur["id"]))
            self.audit(case_id, "connection.updated", actor,
                       {"name": name, **{k.replace("_json", ""): _uj(v) if k.endswith("_json") else v
                                         for k, v in changes.items()}}, server=True)
        return self.get_connection(case_id, name)

    def set_connection_status(self, conn_id: int, status: str, detail: str = "") -> None:
        with self.db.tx() as c:
            c.execute("UPDATE connection SET status=?, status_detail=? WHERE id=?", (status, detail, conn_id))

    def set_probe(self, conn_id: int, probe: dict) -> None:
        cur = self.get_connection_by_id(conn_id)
        with self.db.tx() as c:
            c.execute("UPDATE connection SET probe_json=? WHERE id=?", (_j(probe), conn_id))
        self.audit(cur["case_id"], "connection.probed", "system", {"name": cur["name"], "probe": probe})

    # ------------------------------------------------------------------ credentials (write-only)
    def put_credential(self, conn_id: int, method: str, secret: dict, actor: str,
                       expires_at: str | None = None) -> None:
        cur = self.get_connection_by_id(conn_id)
        if self.get_case(cur["case_id"])["status"] != "open":
            raise SwitchboardError("This case is closed: it can't hold sign-ins any more.")
        ref = f"cred:{conn_id}"
        with self.db.tx() as c:
            self.secrets.put(ref, secret)
            c.execute("INSERT INTO credential(connection_id, method, secret_ref, expires_at, obtained_by, "
                      "obtained_at) VALUES(?,?,?,?,?,?) ON CONFLICT(connection_id) DO UPDATE SET "
                      "method=excluded.method, secret_ref=excluded.secret_ref, expires_at=excluded.expires_at, "
                      "obtained_by=excluded.obtained_by, obtained_at=excluded.obtained_at",
                      (conn_id, method, ref, expires_at, actor, utcnow()))
            c.execute("UPDATE connection SET status='ok', status_detail='' WHERE id=?", (conn_id,))
        self.audit(cur["case_id"], "credential.stored", actor,
                   {"connection": cur["name"], "method": method, "fields": sorted(secret)}, server=True)

    def update_credential_secret(self, conn_id: int, secret: dict) -> None:
        """Refreshed tokens written back by the gateway (no status change). A credential deleted meanwhile (the case
        closed, or the analyst removed it) stays deleted."""
        with self.db.tx() as c:
            if c.execute("SELECT 1 FROM credential WHERE connection_id=?", (conn_id,)).fetchone():
                self.secrets.put(f"cred:{conn_id}", secret)

    def get_credential(self, conn_id: int) -> dict | None:
        """Internal: gateway only. Never return this to an agent or render it in the UI."""
        r = self.db.conn.execute("SELECT * FROM credential WHERE connection_id=?", (conn_id,)).fetchone()
        if r is None:
            return None
        return {"method": r["method"], "expires_at": r["expires_at"], "secret": self.secrets.get(r["secret_ref"])}

    def delete_credential(self, conn_id: int, actor: str) -> None:
        cur = self.get_connection_by_id(conn_id)
        with self.db.tx() as c:
            self.secrets.delete(f"cred:{conn_id}")
            c.execute("DELETE FROM credential WHERE connection_id=?", (conn_id,))
            c.execute("UPDATE connection SET status='needs_reauth', status_detail='credential deleted' WHERE id=?",
                      (conn_id,))
        self.audit(cur["case_id"], "credential.deleted", actor, {"connection": cur["name"]}, server=True)

    # ------------------------------------------------------------------ agent keys
    def create_agent_key(self, case_id: str, label: str, actor: str, expires_at: str | None = None,
                         model: str | None = None) -> str:
        self.get_case(case_id)
        model = check_model(model)
        key = "sbk_" + pysecrets.token_urlsafe(32)
        with self.db.tx() as c:
            c.execute("INSERT INTO agent_key(key_hash, label, case_id, created_at, expires_at, model) "
                      "VALUES(?,?,?,?,?,?)", (sha256_hex(key.encode()), label, case_id, utcnow(), expires_at, model))
        self.audit(case_id, "agent_key.created", actor, {"label": label, "expires_at": expires_at, "model": model},
                   server=True)
        return key

    def set_agent_model(self, key_id: int, model: str, actor: str) -> None:
        model = check_model(model)
        r = self.db.conn.execute("SELECT case_id, model FROM agent_key WHERE id=?", (key_id,)).fetchone()
        if r is None:
            raise NotFound("No such agent key.")
        if r["model"] == model:
            return
        with self.db.tx() as c:
            c.execute("UPDATE agent_key SET model=? WHERE id=?", (model, key_id))
        self.audit(r["case_id"], "agent_key.model_reported", actor, {"key_id": key_id, "model": model})

    def resolve_agent_key(self, plaintext: str) -> dict | None:
        if not plaintext or not plaintext.startswith("sbk_"):
            return None
        self.expire_cases()
        r = self.db.conn.execute("SELECT * FROM agent_key WHERE key_hash=?",
                                 (sha256_hex(plaintext.encode()),)).fetchone()
        if r is None or r["revoked_at"] or (r["expires_at"] and r["expires_at"] <= utcnow()):
            return None
        with self.db.tx() as c:
            c.execute("UPDATE agent_key SET last_used_at=? WHERE id=?", (utcnow(), r["id"]))
        return {"id": r["id"], "label": r["label"], "case_id": r["case_id"], "model": r["model"]}

    def revoke_agent_key(self, key_id: int, actor: str) -> None:
        r = self.db.conn.execute("SELECT case_id, label FROM agent_key WHERE id=?", (key_id,)).fetchone()
        if r is None:
            raise NotFound("No such agent key.")
        with self.db.tx() as c:
            c.execute("UPDATE agent_key SET revoked_at=? WHERE id=?", (utcnow(), key_id))
        self.audit(r["case_id"], "agent_key.revoked", actor, {"label": r["label"]}, server=True)

    def list_agent_keys(self, case_id: str) -> list[dict]:
        return [{k: r[k] for k in ("id", "label", "case_id", "created_at", "expires_at", "revoked_at", "last_used_at",
                                   "model")}
                for r in self.db.conn.execute("SELECT * FROM agent_key WHERE case_id=? ORDER BY id", (case_id,))]

    # ------------------------------------------------------------------ groups
    def _group(self, case_id: str, group_id: str) -> dict:
        r = self.db.conn.execute("SELECT * FROM grp WHERE case_id=? AND id=?", (case_id, group_id)).fetchone()
        if r is None:
            raise NotFound(f"No group {group_id!r} in this case.")
        return dict(r)

    def require_group(self, case_id: str, group_id: str | None) -> None:
        if group_id is not None:
            self._group(case_id, group_id)

    def create_group(self, case_id: str, kind: str, name: str, description: str, parent_id: str | None,
                     actor: str) -> dict:
        self.get_case(case_id)
        kind = (kind or "").strip().lower()
        if not kind or len(kind) > 32:
            raise SwitchboardError("Group kind is required (max 32 chars), e.g. hypothesis, phase, system, topic.")
        if not (name or "").strip():
            raise SwitchboardError("Group name is required.")
        self.require_group(case_id, parent_id)
        with self.db.tx() as c:
            gid = next_id(c, case_id, "G", 4)
            c.execute("INSERT INTO grp(id, case_id, kind, name, description, parent_id, status, created_at) "
                      "VALUES(?,?,?,?,?,?,?,?)",
                      (gid, case_id, kind, name.strip(), description or "", parent_id,
                       "open" if kind == "hypothesis" else None, utcnow()))
        self.audit(case_id, "group.created", actor, {"id": gid, "kind": kind, "name": name,
                                                      "description": description, "parent_id": parent_id})
        return self._group(case_id, gid)

    def list_groups(self, case_id: str) -> list[dict]:
        return [dict(r) for r in self.db.conn.execute("SELECT * FROM grp WHERE case_id=? ORDER BY id", (case_id,))]

    def update_group(self, case_id: str, group_id: str, actor: str, *, name: str | None = None,
                     description: str | None = None, parent_id: str | None = "__keep__",
                     status: str | None = None) -> dict:
        g = self._group(case_id, group_id)
        changes: dict[str, Any] = {}
        if name is not None:
            changes["name"] = name
        if description is not None:
            changes["description"] = description
        if parent_id != "__keep__":
            if parent_id is not None:
                self._group(case_id, parent_id)
                p = parent_id
                while p is not None:  # walk up: refuse cycles
                    if p == group_id:
                        raise SwitchboardError("That move would put a group inside itself.")
                    p = self._group(case_id, p)["parent_id"]
            changes["parent_id"] = parent_id
        if status is not None:
            if g["kind"] != "hypothesis":
                raise SwitchboardError("Only hypothesis groups have a status.")
            if status not in HYPOTHESIS_STATUSES:
                raise SwitchboardError(f"status must be one of {HYPOTHESIS_STATUSES}")
            changes["status"] = status
        if changes:
            with self.db.tx() as c:
                for k, v in changes.items():
                    c.execute(f"UPDATE grp SET {k}=? WHERE case_id=? AND id=?", (v, case_id, group_id))
            self.audit(case_id, "group.updated", actor, {"id": group_id, **changes})
        return self._group(case_id, group_id)

    def merge_groups(self, case_id: str, src_id: str, dst_id: str, actor: str) -> None:
        if src_id == dst_id:
            raise SwitchboardError("Cannot merge a group into itself.")
        self._group(case_id, src_id)
        p = dst_id
        while p is not None:
            if p == src_id:
                raise SwitchboardError("Cannot merge a group into one of its own sub-groups.")
            p = self._group(case_id, p)["parent_id"]
        with self.db.tx() as c:
            for table in ("query", "batch", "finding", "note"):
                c.execute(f"UPDATE {table} SET group_id=? WHERE case_id=? AND group_id=?", (dst_id, case_id, src_id))
            c.execute("UPDATE grp SET parent_id=? WHERE case_id=? AND parent_id=?", (dst_id, case_id, src_id))
            c.execute("DELETE FROM grp WHERE case_id=? AND id=?", (case_id, src_id))
        self.audit(case_id, "group.merged", actor, {"from": src_id, "into": dst_id})

    def move_query(self, case_id: str, query_id: str, group_id: str | None, actor: str) -> None:
        self.require_group(case_id, group_id)
        with self.db.tx() as c:
            n = c.execute("UPDATE query SET group_id=? WHERE case_id=? AND id=?", (group_id, case_id, query_id)).rowcount
        if not n:
            raise NotFound(f"No query {query_id!r} in this case.")
        self.audit(case_id, "query.moved", actor, {"query_id": query_id, "group_id": group_id})

    # ------------------------------------------------------------------ notes
    def add_note(self, case_id: str, text: str, group_id: str | None, actor: str) -> str:
        if not (text or "").strip():
            raise SwitchboardError("Note text is required.")
        self.require_group(case_id, group_id)
        with self.db.tx() as c:
            nid = next_id(c, case_id, "N", 4)
            c.execute("INSERT INTO note(id, case_id, group_id, text, created_at) VALUES(?,?,?,?,?)",
                      (nid, case_id, group_id, text, utcnow()))
        self.audit(case_id, "note.added", actor, {"id": nid, "group_id": group_id, "text": text})
        return nid

    def list_notes(self, case_id: str) -> list[dict]:
        return [dict(r) for r in self.db.conn.execute("SELECT * FROM note WHERE case_id=? ORDER BY id", (case_id,))]

    def list_findings(self, case_id: str) -> list[dict]:
        """Findings stored before v0.4 (findings now live in the agent's report); exported with the case."""
        out = []
        for r in self.db.conn.execute("SELECT * FROM finding WHERE case_id=? ORDER BY id", (case_id,)):
            d = dict(r)
            d["citations"] = _uj(d.pop("citations_json"), [])
            out.append(d)
        return out

    # ------------------------------------------------------------------ global settings
    def get_setting(self, key: str, default: Any = None) -> Any:
        r = self.db.conn.execute("SELECT value_json FROM setting WHERE key=?", (key,)).fetchone()
        return default if r is None else json.loads(r[0])

    def set_setting(self, key: str, value: Any, actor: str) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO setting(key, value_json) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET "
                      "value_json=excluded.value_json", (key, json.dumps(value)))
        self.audit(None, "setting.updated", actor, {"key": key, "value": value})
