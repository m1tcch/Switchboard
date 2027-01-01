"""Browser login helper: the analyst signs in in a real browser on their desktop; the session cookies go straight to
Switchboard through a one-time, short-lived ticket. The agent never sees them, and neither does the terminal."""
import re
import types

import httpx
import pytest
from starlette.testclient import TestClient

from switchboard import browser_login
from switchboard.caller import DEFAULT_UA
from test_web_views import client, state  # noqa: F401  (fixtures)


def start(client, state, name="kib", platform="elastic", config=None):
    state.repo.create_connection("C1", name, platform, config or {"url": "https://kibana.test", "mode": "kibana"},
                                 "session_cookie", "admin")
    r = client.post(f"/cases/C1/connections/{name}/browser-login", data={"csrf": client.csrf})
    assert r.status_code == 303, r.text
    page = client.get(f"/cases/C1/connections/{name}").text
    return re.search(r"http://127\.0\.0\.1:8766/browser-login/[A-Za-z0-9_-]{20,}", page).group(0)


def test_ticket_gives_the_helper_where_to_sign_in(client, state):
    url = start(client, state)
    anon = TestClient(client.app, base_url="http://127.0.0.1:8766")  # same server, but no admin session
    info = anon.get(url.removeprefix("http://127.0.0.1:8766")).json()
    assert info == {"url": "https://kibana.test", "user_agent": DEFAULT_UA, "platform": "elastic",
                    "connection": "kib", "case": "C1"}
    assert any(x["action"] == "credential.browser_login_started" for x in state.auditor.for_case("C1").read_all())


def test_cookies_become_the_credential_once(client, state):
    path = start(client, state).removeprefix("http://127.0.0.1:8766")
    anon = TestClient(client.app, base_url="http://127.0.0.1:8766")
    cookies = [{"name": "sid", "value": "Fe26.2**abc", "domain": "kibana.test"},
               {"name": "other", "value": "x", "domain": "kibana.test"}]
    r = anon.post(path, json={"cookies": cookies})
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    conn = state.repo.get_connection("C1", "kib")
    cred = state.repo.get_credential(conn["id"])
    assert cred["method"] == "session_cookie"
    assert cred["secret"]["cookie_name"] == "sid" and cred["secret"]["value"] == "Fe26.2**abc"
    assert anon.post(path, json={"cookies": cookies}).status_code == 404  # used up
    assert anon.get(path).status_code == 404
    rec = [x for x in state.auditor.for_case("C1").read_all() if x["action"] == "credential.browser_login_done"]
    assert rec and "Fe26" not in str(rec)


def test_missing_session_cookie_names_what_was_seen_and_keeps_the_ticket(client, state):
    path = start(client, state).removeprefix("http://127.0.0.1:8766")
    anon = TestClient(client.app, base_url="http://127.0.0.1:8766")
    r = anon.post(path, json={"cookies": [{"name": "csrf", "value": "1", "domain": "kibana.test"}]})
    assert r.status_code == 400 and "sid" in r.json()["error"] and "csrf" in r.json()["error"]
    assert anon.get(path).status_code == 200  # sign in again and retry


def test_splunk_gets_the_whole_cookie_header(client, state):
    path = start(client, state, "spl", "splunk", {"url": "https://splunk.test:8000", "mode": "web"}) \
        .removeprefix("http://127.0.0.1:8766")
    anon = TestClient(client.app, base_url="http://127.0.0.1:8766")
    r = anon.post(path, json={"cookies": [{"name": "splunkd_8000", "value": "s1", "domain": "splunk.test"},
                                          {"name": "splunkweb_csrf_token_8000", "value": "fk", "domain": "splunk.test"}]})
    assert r.status_code == 200, r.text
    secret = state.repo.get_credential(state.repo.get_connection("C1", "spl")["id"])["secret"]
    assert secret["cookie"] == "splunkd_8000=s1; splunkweb_csrf_token_8000=fk" and secret["form_key"] == "fk"


def test_unknown_or_expired_ticket(client, state, monkeypatch):
    anon = TestClient(client.app, base_url="http://127.0.0.1:8766")
    assert anon.get("/browser-login/" + "x" * 32).status_code == 404
    path = start(client, state).removeprefix("http://127.0.0.1:8766")
    assert anon.get(path).status_code == 200
    now = browser_login.time.monotonic()
    monkeypatch.setattr(browser_login.time, "monotonic", lambda: now + browser_login.TICKET_SECONDS + 1)
    assert anon.get(path).status_code == 404


def test_platform_without_cookie_sign_in_is_refused(client, state):
    state.repo.create_connection("C1", "cs", "crowdstrike", {"cloud": "us-1"}, "oauth_client", "admin")
    r = client.post("/cases/C1/connections/cs/browser-login", data={"csrf": client.csrf})
    assert r.status_code == 400 and "session cookie" in r.text


def test_helper_collects_cookies_until_the_window_closes_and_posts_them():
    class Ctx:
        polls = 0

        def __init__(self):
            self.pages = ["page"]

        def new_page(self):
            return types.SimpleNamespace(goto=lambda url: seen.append(("goto", url)))

        def cookies(self, urls):
            Ctx.polls += 1
            if Ctx.polls == 3:
                self.pages = []  # the analyst closed the window
            return [{"name": "sid", "value": f"v{Ctx.polls}", "domain": "kibana.test", "path": "/"}]

    class Browser:
        def is_connected(self):
            return True

        def new_context(self, user_agent):
            seen.append(("ua", user_agent))
            return Ctx()

        def close(self):
            pass

    class PW:
        chromium = types.SimpleNamespace(launch=lambda **kw: (seen.append(("launch", kw)), Browser())[1])

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    seen, posted = [], []

    def handler(req):
        if req.method == "GET":
            return httpx.Response(200, json={"url": "https://kibana.test", "user_agent": "UA/1", "platform": "elastic",
                                             "connection": "kib", "case": "C1"})
        posted.append(req.content)
        return httpx.Response(200, json={"ok": True, "status": "signed in"})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    out = browser_login.run("http://127.0.0.1:8766/browser-login/t", http=http, sync_playwright=PW, sleep=lambda s: None)
    assert out["ok"] is True
    assert ("ua", "UA/1") in seen and ("goto", "https://kibana.test") in seen
    assert seen[0][0] == "launch" and seen[0][1]["headless"] is False
    assert b'"v3"' in posted[0]  # the last cookies seen before the window closed


def test_helper_explains_how_to_install_the_browser_driver(monkeypatch):
    import builtins
    real = builtins.__import__

    def no_playwright(name, *a, **kw):
        if name.startswith("playwright"):
            raise ImportError(name)
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_playwright)
    with pytest.raises(SystemExit, match="pip install"):
        browser_login.run("http://127.0.0.1:8766/browser-login/t", http=httpx.Client(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"url": "https://k.test",
                                                                              "user_agent": "UA"}))))


def test_connection_without_a_web_address_is_refused(client, state):
    state.repo.create_connection("C1", "vr", "velociraptor", {"mode": "api"}, "mtls_cert", "admin")
    r = client.post("/cases/C1/connections/vr/browser-login", data={"csrf": client.csrf})
    assert r.status_code == 400 and "web address" in r.text
