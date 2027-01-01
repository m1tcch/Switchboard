"""Case lifecycle: closing a case deletes its sign-ins and keys; an expiry date closes it the same way."""
import pytest

from test_web_views import client, state  # noqa: F401  (fixtures)
from switchboard.util import SwitchboardError


def setup(repo):
    repo.create_case("C9", "t", "auto", "admin")
    a = repo.create_connection("C9", "falcon", "crowdstrike", {"cloud": "us-1"}, "oauth_client", "admin")
    b = repo.create_connection("C9", "s1", "sentinelone", {"url": "https://acme.sentinelone.net"}, "api_token", "admin")
    repo.put_credential(a["id"], "oauth_client", {"client_id": "x", "client_secret": "y"}, "admin")
    repo.put_credential(b["id"], "api_token", {"type": "api_token", "value": "t" * 30}, "admin")
    key = repo.create_agent_key("C9", "claude", "admin")
    return a, b, key


def test_close_deletes_sign_ins_revokes_keys_and_lists_what_to_revoke(parts):
    repo = parts.repo
    a, b, key = setup(repo)
    revoke = repo.close_case("C9", "admin")
    assert repo.get_credential(a["id"]) is None and repo.get_credential(b["id"]) is None
    assert parts.secrets.get(f"cred:{a['id']}") is None
    assert repo.resolve_agent_key(key) is None
    assert {r["connection"] for r in revoke} == {"falcon", "s1"}
    assert {r["auth_method"] for r in revoke} == {"oauth_client", "api_token"}
    case = repo.get_case("C9")
    assert case["status"] == "closed" and {r["connection"] for r in case["revoke"]} == {"falcon", "s1"}
    actions = [r["action"] for r in parts.auditor.for_case("C9").read_all()]
    assert "credentials.purged" in actions and "agent_keys.revoked" in actions
    assert repo.get_connection("C9", "falcon")["status"] == "needs_reauth"


def test_expiry_closes_the_case_like_closing_it(parts):
    repo = parts.repo
    a, _, key = setup(repo)
    repo.update_case("C9", "admin", expires_at="2099-01-01")
    assert repo.expire_cases() == [] and repo.get_case("C9")["status"] == "open"
    repo.update_case("C9", "admin", expires_at="2026-06-30T12:00:00Z")
    assert repo.get_case("C9")["expires_at"] == "2026-06-30T12:00:00Z"
    assert repo.expire_cases() == ["C9"]
    assert repo.get_case("C9")["status"] == "closed" and repo.get_credential(a["id"]) is None
    assert repo.resolve_agent_key(key) is None
    rec = [r for r in parts.auditor.for_case("C9").read_all() if r["action"] == "case.closed"][-1]
    assert rec["actor"] == "system:expiry"


def test_expiry_date_is_checked(parts):
    repo = parts.repo
    setup(repo)
    with pytest.raises(SwitchboardError):
        repo.update_case("C9", "admin", expires_at="next tuesday")
    repo.update_case("C9", "admin", expires_at="2027-03-01")
    assert repo.get_case("C9")["expires_at"] == "2027-03-01T23:59:59Z"  # a bare date lasts the whole day
    repo.update_case("C9", "admin", expires_at="")
    assert repo.get_case("C9")["expires_at"] is None


def test_agent_of_an_expired_case_is_turned_away(parts):
    repo = parts.repo
    _, _, key = setup(repo)
    repo.update_case("C9", "admin", expires_at="2026-01-01")
    assert repo.resolve_agent_key(key) is None and repo.get_case("C9")["status"] == "closed"


def test_closed_case_page_says_what_to_revoke(client, state):
    r = client.post("/cases/C1/close", data={"csrf": client.csrf})
    assert r.status_code == 303
    page = client.get("/cases/C1").text
    assert "Revoke these on the customer" in page and "c1" in page and "api_key" in page
    assert state.repo.get_credential(state.repo.get_connection("C1", "c1")["id"]) is None


def test_case_settings_set_an_expiry(client, state):
    r = client.post("/cases/C1/settings", data={"csrf": client.csrf, "title": "t", "approval_mode": "manual",
                                                "expires_at": "2027-02-01"})
    assert r.status_code == 303 and state.repo.get_case("C1")["expires_at"] == "2027-02-01T23:59:59Z"
    assert "2027-02-01" in client.get("/cases/C1").text


def test_closed_case_connections_leave_needs_attention(client, state):
    state.repo.close_case("C1", "admin")
    assert "needs sign-in" not in client.get("/").text


def test_no_credential_comes_back_after_close(client, state):
    conn = state.repo.get_connection("C1", "c1")
    state.repo.close_case("C1", "admin")
    with pytest.raises(SwitchboardError, match="closed"):
        state.repo.put_credential(conn["id"], "api_key", {"api_key": "NEW"}, "admin")
    state.repo.update_credential_secret(conn["id"], {"api_key": "REFRESHED"})  # a late token refresh
    assert not state.secrets.exists(f"cred:{conn['id']}")
    assert state.repo.get_credential(conn["id"]) is None


def test_browser_login_link_dies_with_the_case(client, state):
    import re
    state.repo.create_connection("C1", "kib", "elastic", {"url": "https://kibana.test", "mode": "kibana"},
                                 "session_cookie", "admin")
    client.post("/cases/C1/connections/kib/browser-login", data={"csrf": client.csrf})
    path = re.search(r"/browser-login/[A-Za-z0-9_-]{20,}", client.get("/cases/C1/connections/kib").text).group(0)
    state.repo.close_case("C1", "admin")
    r = client.post(path, json={"cookies": [{"name": "sid", "value": "v"}]})
    assert r.status_code == 404
