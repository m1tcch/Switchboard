import pytest

from switchboard.util import NotFound, Refused, SwitchboardError


def _case(repo, cid="CASE1", mode="auto"):
    repo.create_case(cid, "Test", mode, "admin")
    return repo.create_connection(cid, "c1", "stub", {"url": "https://x"}, "api_key", "admin")


def test_case_id_validated(repo):
    with pytest.raises(SwitchboardError):
        repo.create_case("../bad", "x", "auto", "admin")
    with pytest.raises(SwitchboardError):
        repo.create_case("OK", "x", "sometimes", "admin")


def test_agent_key_shown_once_hash_stored(repo, parts):
    _case(repo)
    key = repo.create_agent_key("CASE1", "claude", "admin")
    assert key.startswith("sbk_")
    raw = (parts.settings.home / "switchboard.db").read_bytes()
    assert key.encode() not in raw
    k = repo.resolve_agent_key(key)
    assert k["case_id"] == "CASE1" and k["label"] == "claude"
    assert repo.resolve_agent_key("sbk_wrong") is None


def test_revoked_key_rejected(repo):
    _case(repo)
    key = repo.create_agent_key("CASE1", "claude", "admin")
    kid = repo.resolve_agent_key(key)["id"]
    repo.revoke_agent_key(kid, "admin")
    assert repo.resolve_agent_key(key) is None


def test_credential_never_in_audit(repo, parts):
    c = _case(repo)
    repo.put_credential(c["id"], "api_key", {"api_key": "S3CRET"}, "admin")
    assert repo.get_credential(c["id"])["secret"] == {"api_key": "S3CRET"}
    for f in (parts.settings.home / "audit").glob("*.jsonl"):
        assert "S3CRET" not in f.read_text(encoding="utf-8")
    rows = parts.db.conn.execute("SELECT * FROM credential").fetchall()
    assert all("S3CRET" not in str(tuple(r)) for r in rows)
    assert "S3CRET" not in str(repo.get_connection("CASE1", "c1"))


def test_connection_unique_per_case(repo):
    _case(repo)
    with pytest.raises(SwitchboardError):
        repo.create_connection("CASE1", "c1", "stub", {"url": "https://y"}, "api_key", "admin")


def test_connection_bad_method_refused(repo):
    repo.create_case("CASE1", "Test", "auto", "admin")
    with pytest.raises(SwitchboardError):
        repo.create_connection("CASE1", "c1", "stub", {"url": "https://x"}, "cookie", "admin")


def test_get_connection_other_case_not_found(repo):
    _case(repo)
    repo.create_case("CASE2", "Other", "auto", "admin")
    with pytest.raises(NotFound):
        repo.get_connection("CASE2", "c1")


def test_group_tree_and_cycle_refused(repo):
    _case(repo)
    a = repo.create_group("CASE1", "Phase", "Initial access", "", None, "agent:x")
    b = repo.create_group("CASE1", "system", "SystemA", "", a["id"], "agent:x")
    assert a["kind"] == "phase" and b["parent_id"] == a["id"]
    with pytest.raises(SwitchboardError):
        repo.update_group("CASE1", a["id"], "admin", parent_id=b["id"])
    with pytest.raises(NotFound):
        repo.create_group("CASE1", "system", "x", "", "G-9999", "agent:x")


def test_merge_groups_moves_children(repo):
    _case(repo)
    a = repo.create_group("CASE1", "phase", "A", "", None, "admin")
    b = repo.create_group("CASE1", "phase", "B", "", None, "admin")
    child = repo.create_group("CASE1", "system", "C", "", a["id"], "admin")
    nid = repo.add_note("CASE1", "hello", a["id"], "admin")
    repo.merge_groups("CASE1", a["id"], b["id"], "admin")
    groups = {g["id"]: g for g in repo.list_groups("CASE1")}
    assert a["id"] not in groups and groups[child["id"]]["parent_id"] == b["id"]
    assert repo.list_notes("CASE1")[0]["group_id"] == b["id"] and nid


def test_hypothesis_status_only_on_hypothesis_kind(repo):
    _case(repo)
    p = repo.create_group("CASE1", "phase", "P", "", None, "admin")
    h = repo.create_group("CASE1", "hypothesis", "H", "", None, "admin")
    with pytest.raises(SwitchboardError):
        repo.update_group("CASE1", p["id"], "admin", status="supported")
    repo.update_group("CASE1", h["id"], "admin", status="supported")
    assert {g["id"]: g for g in repo.list_groups("CASE1")}[h["id"]]["status"] == "supported"
    with pytest.raises(SwitchboardError):
        repo.update_group("CASE1", h["id"], "admin", status="maybe")
