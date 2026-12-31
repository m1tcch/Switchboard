import json

import pytest

from switchboard.audit import AuditLog, AuditTamperError
from switchboard import db as dbm

KEY = b"a" * 32


def _log(tmp_path, n=3, key=KEY):
    log = AuditLog(tmp_path / "c.jsonl", key)
    for i in range(n):
        log.append("test.event", "admin", {"i": i})
    return log


def _lines(log):
    return log.path.read_text(encoding="utf-8").splitlines()


def test_chain_verifies(tmp_path):
    log = _log(tmp_path)
    v = log.verify()
    assert v["ok"] and v["records"] == 3 and v["head_hash"] == log.head()["hash"]


def test_edit_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log)
    rec = json.loads(lines[1]); rec["details"]["i"] = 99
    lines[1] = json.dumps(rec, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditTamperError):
        log.read_all()
    assert not log.verify()["ok"]


def test_delete_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log)
    del lines[1]
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditTamperError):
        log.read_all()


def test_reorder_detected(tmp_path):
    log = _log(tmp_path)
    lines = _lines(log)
    lines[0], lines[1] = lines[1], lines[0]
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditTamperError):
        log.read_all()


def test_wrong_key_detected(tmp_path):
    _log(tmp_path)
    with pytest.raises(AuditTamperError):
        AuditLog(tmp_path / "c.jsonl", b"b" * 32).read_all()


def test_next_id_per_case(tmp_path):
    d = dbm.Database(tmp_path / "x.db")
    with d.tx() as c:
        assert dbm.next_id(c, "A", "Q", 6) == "Q-000001"
        assert dbm.next_id(c, "A", "Q", 6) == "Q-000002"
        assert dbm.next_id(c, "B", "Q", 6) == "Q-000001"
        assert dbm.next_id(c, "A", "G", 4) == "G-0001"
