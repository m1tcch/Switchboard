"""Append-only, HMAC-chained audit log (JSON Lines). Ported from ElasticHarness.

Each record carries `seq`, `prev_hash` and `hash = HMAC-SHA256(key, canonical(record without hash))`.
Editing, deleting, reordering or inserting a record breaks the chain. Keys live in the secret store.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets as pysecrets
import threading
from pathlib import Path
from typing import Any

from .util import SwitchboardError, canonical_json, utcnow

GENESIS = "0" * 64
SERVER_CHAIN = "_server"


class AuditTamperError(SwitchboardError):
    pass


class AuditLog:
    def __init__(self, path: Path, key: bytes):
        self.path = Path(path)
        self.key = key
        self._lock = threading.Lock()
        self._tail: tuple[int, str] | None = None  # (seq, hash) of the last verified record

    def _digest(self, rec: dict[str, Any]) -> str:
        body = {k: v for k, v in rec.items() if k != "hash"}
        return hmac.new(self.key, canonical_json(body), hashlib.sha256).hexdigest()

    def read_all(self, verify: bool = True) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        records: list[dict[str, Any]] = []
        prev = GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    raise AuditTamperError(f"Audit log line {lineno} is not valid JSON.") from None
                if verify:
                    if rec.get("seq") != len(records) + 1:
                        raise AuditTamperError(f"Audit log sequence break at line {lineno}.")
                    if rec.get("prev_hash") != prev:
                        raise AuditTamperError(f"Audit log chain break at seq {rec.get('seq')}.")
                    if not hmac.compare_digest(rec.get("hash", ""), self._digest(rec)):
                        raise AuditTamperError(f"Audit log record seq {rec.get('seq')} was modified.")
                prev = rec.get("hash", "")
                records.append(rec)
        return records

    def append(self, action: str, actor: str, details: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if self._tail is None:  # verify the whole chain once per process, then track the tail
                recs = self.read_all(verify=True)
                self._tail = (recs[-1]["seq"], recs[-1]["hash"]) if recs else (0, GENESIS)
            seq, prev = self._tail[0] + 1, self._tail[1]
            rec = {"seq": seq, "ts": utcnow(), "actor": actor, "action": action,
                   "details": details, "prev_hash": prev}
            rec["hash"] = self._digest(rec)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._tail = (seq, rec["hash"])
            return rec

    def head(self) -> dict[str, Any] | None:
        recs = self.read_all(verify=True)
        return recs[-1] if recs else None

    def verify(self) -> dict[str, Any]:
        try:
            recs = self.read_all(verify=True)
        except AuditTamperError as e:
            return {"ok": False, "records": None, "head_hash": None, "problems": [str(e)]}
        return {"ok": True, "records": len(recs), "head_hash": recs[-1]["hash"] if recs else None,
                "problems": []}


_CHAIN_ID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


class Auditor:
    """One chain per case plus a server chain; HMAC keys kept in the secret store."""

    def __init__(self, home: Path, secrets):
        self.root = Path(home) / "audit"
        self.secrets = secrets
        self._logs: dict[str, AuditLog] = {}
        self._lock = threading.Lock()

    def _get(self, chain: str) -> AuditLog:
        if not _CHAIN_ID.match(chain):
            raise SwitchboardError(f"Invalid audit chain id {chain!r}")
        with self._lock:
            if chain not in self._logs:
                ref = f"audit:{chain}"
                sec = self.secrets.get(ref)
                if sec is None:
                    sec = {"key": pysecrets.token_hex(32)}
                    self.secrets.put(ref, sec)
                self._logs[chain] = AuditLog(self.root / f"{chain}.jsonl", bytes.fromhex(sec["key"]))
            return self._logs[chain]

    def for_case(self, case_id: str) -> AuditLog:
        return self._get(case_id)

    def server(self) -> AuditLog:
        return self._get(SERVER_CHAIN)

    def chains(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("*.jsonl")) if self.root.exists() else []
