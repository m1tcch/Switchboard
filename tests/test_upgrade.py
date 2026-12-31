"""In-place upgrades: a new image on the old data folder keeps cases, sign-ins, usage and queued work."""
import sqlite3

import httpx
import pytest

from fakes import mock_platform, register_stub
from switchboard.app_state import AppState
from switchboard.db import MIGRATIONS, SCHEMA_VERSION
from switchboard.util import SwitchboardError

KEY = b"k" * 32


def _v01_db(path):
    """The v0.1 schema: no later columns, user_version 0."""
    from switchboard.db import SCHEMA
    c = sqlite3.connect(path)
    c.executescript(SCHEMA)
    added = {(t, col) for t, col, _ in MIGRATIONS}
    for table, col in added:
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})") if r[1] != col]
        c.executescript(f"CREATE TABLE _t AS SELECT {', '.join(cols)} FROM {table}; DROP TABLE {table}; "
                        f"ALTER TABLE _t RENAME TO {table};")
    c.execute("INSERT INTO case_(id, title, approval_mode, status, created_at) VALUES('OLD','t','auto','open','x')")
    c.execute("INSERT INTO usage(case_id, tool, est_tokens, ts) VALUES('OLD','query',1234,'2026-12-01T00:00:00Z')")
    c.commit()
    c.close()


def test_old_data_folder_is_backed_up_then_upgraded_without_losing_rows(home):
    _v01_db(home.home / "switchboard.db")
    s = AppState.open(home, KEY)
    assert s.repo.get_case("OLD")["title"] == "t"
    assert s.db.conn.execute("SELECT est_tokens FROM usage").fetchone()[0] == 1234
    assert s.db.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert "error_kind" in {r[1] for r in s.db.conn.execute("PRAGMA table_info(query)")}
    backups = list((home.home / "backups").glob("switchboard-*-before-v*.db"))
    assert len(backups) == 1
    b = sqlite3.connect(backups[0])
    assert b.execute("SELECT title FROM case_").fetchone()[0] == "t"
    assert b.execute("PRAGMA user_version").fetchone()[0] == 0
    b.close()
    s.db.conn.raw.close()
    AppState.open(home, KEY)  # already current: no second backup
    assert len(list((home.home / "backups").glob("*.db"))) == 1


def test_a_new_data_folder_needs_no_backup(home):
    AppState.open(home, KEY)
    assert not (home.home / "backups").exists()


def test_a_different_master_key_is_refused_at_start(home):
    s = AppState.open(home, KEY)
    s.repo.create_case("C1", "t", "auto", "admin")
    c = s.repo.create_connection("C1", "c1", "elastic", {"url": "https://es.example.com"}, "api_key", "admin")
    s.repo.put_credential(c["id"], "api_key", {"api_key": "x"}, "admin")
    s.db.conn.raw.close()
    with pytest.raises(SwitchboardError, match="master key does not match"):
        AppState.open(home, b"z" * 32)
    assert AppState.open(home, KEY).repo.get_credential(c["id"])["secret"] == {"api_key": "x"}


def test_restart_resumes_approved_work_and_flags_interrupted_runs(home, monkeypatch):
    register_stub(monkeypatch)
    transport, calls = mock_platform()
    s = AppState.open(home, KEY, transport=transport, wait_seconds=5)
    s.repo.create_case("C1", "t", "auto", "admin")
    c = s.repo.create_connection("C1", "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    s.repo.put_credential(c["id"], "api_key", {"api_key": "T"}, "admin")
    agent = s.repo.resolve_agent_key(s.repo.create_agent_key("C1", "claude", "admin"))
    a = s.engine.submit(agent, "c1", "users", "one")["query_id"]
    b = s.engine.submit(agent, "c1", "users", "two")["query_id"]
    with s.db.tx() as x:  # as if the container stopped with one approved query waiting and one mid-run
        x.execute("UPDATE query SET status='queued', evidence_sha256=NULL WHERE id=?", (a,))
        x.execute("UPDATE query SET status='running' WHERE id=?", (b,))
    s.db.conn.raw.close()

    s2 = AppState.open(home, KEY, transport=transport, wait_seconds=5)
    s2.engine.recover_on_start()
    s2.engine.wait("C1", a, 5)
    assert s2.engine.query_view("C1", a)["status"] == "succeeded"
    rb = s2.engine._row("C1", b)
    assert rb["status"] == "failed" and rb["error_kind"] == "transient" and "restart" in rb["error"]
    from switchboard.engine import rerun_advice
    assert rerun_advice(rb, s2.repo.get_connection("C1", "c1"))[0]
