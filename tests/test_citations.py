import pytest

from switchboard import citations
from switchboard.util import Refused


def _seed(repo, parts, status="succeeded", case="CASE1"):
    if not any(c["id"] == case for c in repo.list_cases()):
        repo.create_case(case, "t", "auto", "admin")
        repo.create_connection(case, "c1", "stub", {"url": "https://x"}, "api_key", "admin")
    doc = {"query_id": "Q-000001", "connection": "c1", "request": {"query": "q"},
           "columns": ["user", "count"], "rows": [{"user": "alice", "count": 3}, {"user": "bob", "count": 7}],
           "raw": None}
    sha = parts.evidence.save(case, doc)
    conn_id = repo.get_connection(case, "c1")["id"]
    with parts.db.tx() as c:
        c.execute("INSERT INTO query(id, case_id, connection_id, status, evidence_sha256, query_text) "
                  "VALUES('Q-000001',?,?,?,?, 'q')", (case, conn_id, status, sha))
    return sha


def test_citation_matches(repo, parts):
    sha = _seed(repo, parts)
    out = citations.verify(repo, "CASE1", [{"query_id": "Q-000001", "row": 1, "fields": {"user": "bob", "count": "7"}}])
    assert out[0]["evidence_sha256"] == sha and out[0]["connection"] == "c1"


def test_citation_value_mismatch_refused(repo, parts):
    _seed(repo, parts)
    with pytest.raises(Refused, match="count"):
        citations.verify(repo, "CASE1", [{"query_id": "Q-000001", "row": 1, "fields": {"count": 8}}])


def test_citation_other_case_refused(repo, parts):
    _seed(repo, parts)
    repo.create_case("CASE2", "t", "auto", "admin")
    with pytest.raises(Refused):
        citations.verify(repo, "CASE2", [{"query_id": "Q-000001", "row": 0, "fields": {"user": "alice"}}])


def test_citation_failed_query_refused(repo, parts):
    _seed(repo, parts, status="failed")
    with pytest.raises(Refused):
        citations.verify(repo, "CASE1", [{"query_id": "Q-000001", "row": 0, "fields": {"user": "alice"}}])


def test_citation_row_out_of_range(repo, parts):
    _seed(repo, parts)
    with pytest.raises(Refused, match="range"):
        citations.verify(repo, "CASE1", [{"query_id": "Q-000001", "row": 2, "fields": {"user": "alice"}}])


def test_citation_needs_fields_and_one_citation(repo, parts):
    _seed(repo, parts)
    with pytest.raises(Refused):
        citations.verify(repo, "CASE1", [])
    with pytest.raises(Refused):
        citations.verify(repo, "CASE1", [{"query_id": "Q-000001", "row": 0, "fields": {}}])


def test_record_finding_and_review(repo, parts):
    _seed(repo, parts)
    g = repo.create_group("CASE1", "hypothesis", "H", "", None, "admin")
    fid = repo.record_finding("CASE1", g["id"], "bob ran 7", [{"query_id": "Q-000001", "row": 1, "fields": {"count": 7}}], "agent:x")
    repo.review_finding("CASE1", fid, "confirmed", "ok", "admin")
    f = repo.list_findings("CASE1")[0]
    assert f["status"] == "confirmed" and f["citations"][0]["evidence_sha256"]
