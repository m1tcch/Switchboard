"""SQLite storage: one connection, one re-entrant lock, explicit transactions."""

from __future__ import annotations

import logging
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .secretstore import TABLE as SECRET_TABLE

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1), password_hash TEXT, salt TEXT,
    created_at TEXT);
CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value_json TEXT);
CREATE TABLE IF NOT EXISTS case_(id TEXT PRIMARY KEY, title TEXT, approval_mode TEXT, policy_json TEXT,
    status TEXT, created_at TEXT, closed_at TEXT);
CREATE TABLE IF NOT EXISTS connection(id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, name TEXT NOT NULL,
    platform TEXT NOT NULL, config_json TEXT, auth_method TEXT, caller_json TEXT, policy_json TEXT,
    approval_mode TEXT, probe_json TEXT, status TEXT, status_detail TEXT, created_at TEXT,
    UNIQUE(case_id, name));
CREATE TABLE IF NOT EXISTS credential(connection_id INTEGER PRIMARY KEY, method TEXT, secret_ref TEXT,
    expires_at TEXT, obtained_by TEXT, obtained_at TEXT);
CREATE TABLE IF NOT EXISTS agent_key(id INTEGER PRIMARY KEY, key_hash TEXT UNIQUE NOT NULL, label TEXT,
    case_id TEXT NOT NULL, created_at TEXT, expires_at TEXT, revoked_at TEXT, last_used_at TEXT);
CREATE TABLE IF NOT EXISTS grp(id TEXT NOT NULL, case_id TEXT NOT NULL, kind TEXT, name TEXT,
    description TEXT, parent_id TEXT, status TEXT, created_at TEXT, PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS query(id TEXT NOT NULL, case_id TEXT NOT NULL, connection_id INTEGER,
    agent_key_id INTEGER, tool TEXT, language TEXT, query_text TEXT, options_json TEXT, purpose TEXT,
    time_from TEXT, time_to TEXT, group_id TEXT, batch_id TEXT, approval_state TEXT, approved_by TEXT,
    status TEXT, refusal_check TEXT, error TEXT, http_calls INTEGER DEFAULT 0, row_count INTEGER,
    bytes INTEGER, est_tokens INTEGER DEFAULT 0, duration_ms INTEGER, evidence_sha256 TEXT,
    platform_stats_json TEXT, created_at TEXT, started_at TEXT, finished_at TEXT,
    PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS batch(id TEXT NOT NULL, case_id TEXT NOT NULL, purpose TEXT, group_id TEXT,
    state TEXT, decided_by TEXT, created_at TEXT, PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS finding(id TEXT NOT NULL, case_id TEXT NOT NULL, group_id TEXT,
    statement TEXT, citations_json TEXT, status TEXT, reviewed_by TEXT, note TEXT, created_at TEXT,
    PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS note(id TEXT NOT NULL, case_id TEXT NOT NULL, group_id TEXT, text TEXT,
    created_at TEXT, PRIMARY KEY(case_id, id));
CREATE TABLE IF NOT EXISTS seq(case_id TEXT NOT NULL, prefix TEXT NOT NULL, n INTEGER NOT NULL,
    PRIMARY KEY(case_id, prefix));
CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY, case_id TEXT, agent_key_id INTEGER, tool TEXT,
    query_id TEXT, est_tokens INTEGER, ts TEXT);
CREATE TABLE IF NOT EXISTS reported_usage(id INTEGER PRIMARY KEY, case_id TEXT, agent_key_id INTEGER, source TEXT,
    model TEXT, input_tokens INTEGER DEFAULT 0, output_tokens INTEGER DEFAULT 0, cache_read_tokens INTEGER DEFAULT 0,
    cache_write_tokens INTEGER DEFAULT 0, cost_usd REAL, ts TEXT);
CREATE TABLE IF NOT EXISTS otel_state(agent_key_id INTEGER NOT NULL, series TEXT NOT NULL, value REAL,
    PRIMARY KEY(agent_key_id, series));
{SECRET_TABLE};
"""


MIGRATIONS = [("usage", "model", "TEXT"), ("usage", "out_tokens", "INTEGER DEFAULT 0"), ("agent_key", "model", "TEXT"),
              ("query", "rerun_of", "TEXT"), ("query", "requested_time_json", "TEXT"),
              ("query", "error_kind", "TEXT"), ("case_", "expires_at", "TEXT"), ("case_", "revoke_json", "TEXT"),
              ("case_", "purged_at", "TEXT"), ("case_", "tlp", "TEXT"), ("case_", "privileged", "INTEGER DEFAULT 0"),
              ("case_", "country", "TEXT")]


# Bump when SCHEMA or MIGRATIONS change: a data folder below it is backed up before it is upgraded.
SCHEMA_VERSION = 2
log = logging.getLogger("switchboard")


def _backup_before_upgrade(conn: sqlite3.Connection, path: Path, version: int) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = path.parent / "backups" / f"switchboard-{stamp}-before-v{SCHEMA_VERSION}.db"
    dest.parent.mkdir(parents=True, exist_ok=True)
    out = sqlite3.connect(dest)
    try:
        conn.backup(out)
    finally:
        out.close()
    log.warning("Upgrading the database from schema v%s to v%s; copy saved to %s", version, SCHEMA_VERSION, dest)


def connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    existing = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='query'").fetchone()
    if existing and version < SCHEMA_VERSION:
        _backup_before_upgrade(conn, path, version)
    conn.executescript(SCHEMA)
    for table, col, kind in MIGRATIONS:  # columns added after v0.1; CREATE IF NOT EXISTS never adds them
        if col not in {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")
    if version < SCHEMA_VERSION:
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    return conn


class _Result:
    def __init__(self, rows: list, rowcount: int):
        self._rows, self.rowcount = rows, rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list:
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class LockedConnection:
    """Serialises every statement on the shared connection (worker threads read while others write)."""

    def __init__(self, raw: sqlite3.Connection, lock: threading.RLock):
        self.raw, self.lock = raw, lock

    def execute(self, sql: str, args: tuple = ()) -> _Result:
        with self.lock:
            cur = self.raw.execute(sql, args)
            return _Result(cur.fetchall(), cur.rowcount)

    @property
    def in_transaction(self) -> bool:
        return self.raw.in_transaction

    def commit(self) -> None:
        with self.lock:
            self.raw.commit()


class Database:
    def __init__(self, path: Path):
        self.lock = threading.RLock()
        self.conn = LockedConnection(connect(path), self.lock)
        self._depth = 0

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            outer = self._depth == 0
            if outer:
                self.conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield self.conn
            except BaseException:
                self._depth -= 1
                if outer:
                    self.conn.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                self.conn.execute("COMMIT")


def next_id(conn: sqlite3.Connection, case_id: str, prefix: str, width: int) -> str:
    conn.execute("INSERT INTO seq(case_id, prefix, n) VALUES(?,?,1) "
                 "ON CONFLICT(case_id, prefix) DO UPDATE SET n = n + 1", (case_id, prefix))
    n = conn.execute("SELECT n FROM seq WHERE case_id=? AND prefix=?", (case_id, prefix)).fetchone()[0]
    return f"{prefix}-{n:0{width}d}"
