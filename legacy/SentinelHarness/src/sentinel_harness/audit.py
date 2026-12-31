"""Append-only, hash-chained audit log (JSON Lines).

Each entry contains the SHA-256 of the previous entry, so any edit, deletion or
reordering of past entries breaks the chain and is detected by `verify_chain`.
The log is also the single source of truth for investigation state (hypotheses,
approvals, findings): state is rebuilt by replaying it, so nothing can change
state without being logged.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import socket
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@contextmanager
def file_lock(path: Path, timeout: float = 30.0) -> Iterator[None]:
    lock = path.with_suffix(path.suffix + ".lock")
    deadline = time.time() + timeout
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            break
        except FileExistsError:
            # break stale locks (>60s old)
            try:
                if time.time() - lock.stat().st_mtime > 60:
                    lock.unlink(missing_ok=True)
                    continue
            except FileNotFoundError:
                continue
            if time.time() > deadline:
                raise TimeoutError(f"Could not lock {path}")
            time.sleep(0.05)
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


class AuditLog:
    def __init__(self, path: Path, channel: str):
        self.path = path
        self.channel = channel  # "mcp" (Claude via MCP server) or "cli" (analyst)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def _tail(self) -> tuple[int, str]:
        last = None
        with self.path.open("rb") as fh:
            try:
                fh.seek(-65536, os.SEEK_END)
            except OSError:
                fh.seek(0)
            for line in fh.read().splitlines():
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        entry = json.loads(last)
        return entry["seq"], entry["hash"]

    def append(self, event: str, data: dict, actor: dict | None = None) -> dict:
        with file_lock(self.path):
            seq, prev = self._tail()
            entry = {
                "seq": seq + 1,
                "ts": utcnow(),
                "channel": self.channel,
                "os_user": getpass.getuser(),
                "host": socket.gethostname(),
                "actor": actor,
                "event": event,
                "data": data,
                "prev_hash": prev,
            }
            entry["hash"] = sha256(canonical(entry))
            with self.path.open("ab") as fh:
                fh.write(canonical(entry) + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
        return entry

    def entries(self) -> list[dict]:
        out = []
        with self.path.open("rb") as fh:
            for line in fh:
                if line.strip():
                    out.append(json.loads(line))
        return out


def verify_chain(path: Path) -> tuple[bool, list[str]]:
    problems: list[str] = []
    prev = GENESIS
    expected_seq = 1
    with path.open("rb") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                problems.append(f"line {lineno}: not valid JSON")
                continue
            claimed = entry.pop("hash", None)
            if entry.get("prev_hash") != prev:
                problems.append(f"seq {entry.get('seq')}: prev_hash mismatch (chain broken)")
            if entry.get("seq") != expected_seq:
                problems.append(f"line {lineno}: expected seq {expected_seq}, got {entry.get('seq')}")
            actual = sha256(canonical(entry))
            if actual != claimed:
                problems.append(f"seq {entry.get('seq')}: entry hash mismatch (entry altered)")
            prev = claimed
            expected_seq = (entry.get("seq") or expected_seq) + 1
    return (not problems), problems
