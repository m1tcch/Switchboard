"""Append-only, HMAC-chained audit log (JSON Lines).

Each record carries `prev_hash` and `hash = HMAC-SHA256(audit_key, canonical(record without hash))`.
Editing, deleting, reordering or inserting any record breaks the chain and is detected by `verify()`.
The HMAC key lives in the OS credential vault, so the chain cannot be silently recomputed by anyone
who can only edit files. The audit log is the single source of truth: hypothesis, finding and query
state is rebuilt by replaying it.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import HarnessError, canonical_json, file_lock

GENESIS = "0" * 64


class AuditTamperError(HarnessError):
    pass


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def human_actor() -> str:
    return f"human:{getpass.getuser()}@{socket.gethostname()}"


AGENT_ACTOR = "agent:mcp"


class AuditLog:
    def __init__(self, path: Path, key: bytes):
        self.path = path
        self.key = key

    def _digest(self, rec: dict[str, Any]) -> str:
        body = {k: v for k, v in rec.items() if k != "hash"}
        return hmac.new(self.key, canonical_json(body), hashlib.sha256).hexdigest()

    def read_all(self, verify: bool = True) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        records: list[dict[str, Any]] = []
        prev = GENESIS
        with open(self.path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    raise AuditTamperError(f"Audit log line {lineno} is not valid JSON.")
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

    def append(self, action: str, actor: str,
               details: dict[str, Any] | Callable[[int], dict[str, Any]],
               pre_commit: Callable[[int, dict[str, Any]], None] | None = None,
               validate: Callable[[list[dict[str, Any]]], None] | None = None) -> dict[str, Any]:
        """Append one record under an exclusive lock.

        details may be a callable receiving the new seq (used to derive IDs like Q-000042).
        validate(records) runs under the lock against the verified current log (e.g. state checks).
        pre_commit(seq, details) runs just before the write (e.g. to move an evidence file into place).
        """
        with file_lock(self.path):
            records = self.read_all(verify=True)
            if validate:
                validate(records)
            seq = len(records) + 1
            prev = records[-1]["hash"] if records else GENESIS
            det = details(seq) if callable(details) else details
            if pre_commit:
                pre_commit(seq, det)
            rec = {"seq": seq, "ts": utcnow(), "actor": actor, "action": action,
                   "details": det, "prev_hash": prev}
            rec["hash"] = self._digest(rec)
            line = json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str) + "\n"
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            return rec

    def head(self) -> dict[str, Any] | None:
        recs = self.read_all(verify=True)
        return recs[-1] if recs else None
