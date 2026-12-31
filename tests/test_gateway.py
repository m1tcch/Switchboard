import httpx
import pytest

from fakes import mock_platform, register_stub
from switchboard.caller import DEFAULT_UA, headers as caller_headers
from switchboard.gateway import Gateway
from switchboard.util import AuthRequired, Refused, SwitchboardError


@pytest.fixture
def setup(parts, monkeypatch):
    register_stub(monkeypatch)
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    conn = repo.create_connection("CASE1", "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    repo.put_credential(conn["id"], "api_key", {"api_key": "TOKEN1"}, "admin")
    return parts, repo.get_connection("CASE1", "c1")


def _audit(parts):
    return [r["action"] for r in parts.auditor.for_case("CASE1").read_all()]


def test_unlisted_route_refused_before_auth(setup, monkeypatch):
    parts, conn = setup
    transport, calls = mock_platform()
    gw = Gateway(parts.repo, transport)
    spy = []
    monkeypatch.setattr(parts.repo, "get_credential", lambda cid: spy.append(cid))
    ctx = gw.context(conn, query_id="Q-000001")
    with pytest.raises(Refused) as e:
        ctx.http("DELETE", "https://api.test/v1/items")
    assert e.value.check == "allowlist" and spy == [] and calls == []
    assert "http.refused" in _audit(parts)


def test_other_host_refused(setup):
    parts, conn = setup
    transport, calls = mock_platform()
    ctx = Gateway(parts.repo, transport).context(conn)
    with pytest.raises(Refused):
        ctx.http("GET", "https://evil.test/v1/items")
    with pytest.raises(Refused):
        ctx.http("GET", "http://api.test/v1/items")  # https only
    assert calls == []


def test_listed_route_sent_with_auth_and_ua(setup):
    parts, conn = setup
    transport, calls = mock_platform()
    r = Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert r.status_code == 200
    h = calls[0].headers
    assert h["authorization"] == "Bearer TOKEN1"
    assert h["user-agent"] == DEFAULT_UA
    assert h["sec-ch-ua"].startswith('"Google Chrome";v="143"')


def test_custom_ua_used(setup):
    parts, conn = setup
    parts.repo.update_connection("CASE1", "c1", "admin", caller={"user_agent": "IR-Team/1.0 case=CASE1"})
    conn = parts.repo.get_connection("CASE1", "c1")
    transport, calls = mock_platform()
    Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert calls[0].headers["user-agent"] == "IR-Team/1.0 case=CASE1"
    assert "sec-ch-ua" not in calls[0].headers  # client hints only for Chromium UAs


def test_forbidden_extra_header_refused():
    with pytest.raises(SwitchboardError):
        caller_headers({"extra_headers": {"Cookie": "x"}})
    with pytest.raises(SwitchboardError):
        caller_headers({"user_agent": "  "})


def test_401_sets_needs_reauth(setup):
    parts, conn = setup
    transport, _ = mock_platform(lambda req: httpx.Response(401, json={}))
    with pytest.raises(AuthRequired):
        Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert parts.repo.get_connection("CASE1", "c1")["status"] == "needs_reauth"


def test_no_credential_is_auth_required(setup):
    parts, conn = setup
    parts.repo.delete_credential(conn["id"], "admin")
    transport, calls = mock_platform()
    with pytest.raises(AuthRequired):
        Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert calls == []


def test_http_audited_with_status(setup):
    parts, conn = setup
    transport, _ = mock_platform()
    Gateway(parts.repo, transport).context(conn, query_id="Q-000009").http("GET", "https://api.test/v1/items")
    rec = [r for r in parts.auditor.for_case("CASE1").read_all() if r["action"] == "http.request"][-1]
    d = rec["details"]
    assert d["status"] == 200 and d["route"] == "items.list" and d["query_id"] == "Q-000009"
    assert d["user_agent"] == DEFAULT_UA and "TOKEN1" not in str(rec)


def _status(parts):
    return parts.repo.get_connection("CASE1", "c1")["status"]


@pytest.mark.parametrize("resp", [
    httpx.Response(302, headers={"location": "https://sso.test/login"}),
    httpx.Response(200, headers={"content-type": "text/html; charset=utf-8"}, text="<html>Sign in</html>"),
])
def test_login_redirect_or_page_is_reauth_not_success(setup, resp):
    parts, conn = setup
    transport, _ = mock_platform(lambda req: resp)
    with pytest.raises(AuthRequired):
        Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert _status(parts) == "needs_reauth"
    assert "connection.needs_reauth" in _audit(parts)


def test_auth_failure_inside_connector_sets_needs_reauth(setup, monkeypatch):
    parts, conn = setup
    stub = register_stub(monkeypatch)

    def expired(*a, **k):
        raise AuthRequired("token expired: sign in again")
    monkeypatch.setattr(stub, "auth", expired)
    transport, calls = mock_platform()
    with pytest.raises(AuthRequired):
        Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test/v1/items")
    assert calls == [] and _status(parts) == "needs_reauth"
    assert "connection.needs_reauth" in _audit(parts)


@pytest.mark.parametrize("path", ["/v1/items/..", "/v1/items/x/../..", "/v1/items/%2e%2e", "/v1/items/.",
                                  "/v1/items/%2E"])
def test_dot_segments_refused(setup, monkeypatch, path):
    parts, conn = setup
    from switchboard.connectors.base import Route
    stub = register_stub(monkeypatch)
    monkeypatch.setattr(stub, "routes", (Route("GET", r"api\.test", r"/v1/items(/[^/]+)*", "items.any"),))
    transport, calls = mock_platform()
    with pytest.raises(Refused):
        Gateway(parts.repo, transport).context(conn).http("GET", "https://api.test" + path)
    assert calls == []


def test_platform_cookies_not_kept_between_requests(setup):
    parts, conn = setup
    seen = []

    def h(req):
        seen.append(req.headers.get("cookie"))
        return httpx.Response(200, json={"rows": []}, headers={"set-cookie": "sid=OLD_USER_SESSION; Path=/"})
    transport, _ = mock_platform(h)
    gw = Gateway(parts.repo, transport)
    gw.context(conn).http("GET", "https://api.test/v1/items")
    gw.context(conn).http("GET", "https://api.test/v1/items")
    assert seen == [None, None]
