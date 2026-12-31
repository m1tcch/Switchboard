import os
import stat

import pytest

from switchboard.evidence import EvidenceError, EvidenceStore

DOC = {"query_id": "Q-000001", "connection": "c", "request": {}, "columns": ["a"],
       "rows": [{"a": 1}, {"a": 2}], "raw": {"x": 1}}


def test_evidence_roundtrip(tmp_path):
    ev = EvidenceStore(tmp_path)
    sha = ev.save("CASE1", DOC)
    assert ev.load("CASE1", sha) == DOC
    assert ev.save("CASE1", DOC) == sha  # idempotent


def test_evidence_tamper_detected(tmp_path):
    ev = EvidenceStore(tmp_path)
    sha = ev.save("CASE1", DOC)
    p = tmp_path / "CASE1" / f"{sha}.json"
    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
    p.write_bytes(p.read_bytes().replace(b'"a":2', b'"a":3'))
    with pytest.raises(EvidenceError):
        ev.load("CASE1", sha)


def test_bad_sha_refused(tmp_path):
    with pytest.raises(EvidenceError):
        EvidenceStore(tmp_path).load("CASE1", "../../etc")
