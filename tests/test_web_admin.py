import re

import pytest
from starlette.testclient import TestClient

from fakes import mock_platform, register_stub
from switchboard.app_state import AppState
from switchboard.web import auth as webauth
from switchboard.web.app import build

PW = "correct horse battery staple"


@pytest.fixture
def state(home, monkeypatch):
    register_stub(monkeypatch)
    transport, calls = mock_platform()
    st = AppState.open(home, master_key=b"m" * 32, transport=transport, wait_seconds=5)
    webauth.set_admin_password(st, PW)
    return st


@pytest.fixture
def client(state):
    return TestClient(build(state), base_url="http://127.0.0.1:8766", follow_redirects=False)


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client):
    page = client.get("/login")
    r = client.post("/login", data={"password": PW, "csrf": csrf_of(page.text)})
    assert r.status_code == 303, r.text
    return csrf_of(client.get("/cases").text)


def test_redirects_to_login(client):
    r = client.get("/cases")
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_wrong_password(client):
    page = client.get("/login")
    r = client.post("/login", data={"password": "nope", "csrf": csrf_of(page.text)})
    assert r.status_code == 401 and "sb_admin" not in r.cookies


def test_session_cookie_flags(client):
    page = client.get("/login")
    r = client.post("/login", data={"password": PW, "csrf": csrf_of(page.text)})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_csrf_required(client):
    login(client)
    r = client.post("/cases", data={"case_id": "C1", "title": "t", "approval_mode": "auto"})
    assert r.status_code == 403
    r = client.post("/cases", data={"case_id": "C1", "title": "t", "approval_mode": "auto", "csrf": "forged"})
    assert r.status_code == 403


def test_agent_key_rejected_on_admin(client, state):
    state.repo.create_case("C1", "t", "auto", "admin")
    key = state.repo.create_agent_key("C1", "claude", "admin")
    r = client.get("/cases", headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_create_case_connection_and_credential(client, state):
    csrf = login(client)
    r = client.post("/cases", data={"case_id": "C1", "title": "Ransomware", "approval_mode": "manual", "csrf": csrf})
    assert r.status_code == 303
    r = client.post("/cases/C1/connections", data={"name": "c1", "platform": "stub", "auth_method": "api_key",
                                                   "config": '{"url": "https://api.test"}', "csrf": csrf})
    assert r.status_code == 303, r.text
    r = client.post("/cases/C1/connections/c1/credential", data={"method": "api_key", "api_key": "S3CRET",
                                                                 "csrf": csrf})
    assert r.status_code == 303, r.text
    conn = state.repo.get_connection("C1", "c1")
    assert conn["status"] == "ok" and conn["probe"]["identity"] == "stub-user"


def test_credential_never_rendered(client, state):
    test_create_case_connection_and_credential(client, state)
    for path in ("/cases", "/cases/C1", "/cases/C1/connections/c1", "/cases/C1/keys", "/settings"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert "S3CRET" not in r.text, path


def test_update_connection_caller_identity(client, state):
    test_create_case_connection_and_credential(client, state)
    csrf = csrf_of(client.get("/cases/C1/connections/c1").text)
    r = client.post("/cases/C1/connections/c1", data={"config": '{"url": "https://api.test"}',
                                                      "user_agent": "IR-Team/1.0", "extra_headers": "{}",
                                                      "policy": '{"max_range_days": 7}', "approval_mode": "auto",
                                                      "csrf": csrf})
    assert r.status_code == 303, r.text
    c = state.repo.get_connection("C1", "c1")
    assert c["caller"]["user_agent"] == "IR-Team/1.0" and c["policy"] == {"max_range_days": 7}
    assert c["approval_mode"] == "auto"


def test_bad_input_shows_error_not_500(client, state):
    test_create_case_connection_and_credential(client, state)
    csrf = csrf_of(client.get("/cases/C1/connections/c1").text)
    r = client.post("/cases/C1/connections/c1", data={"config": "{not json", "user_agent": "", "extra_headers": "{}",
                                                      "policy": "{}", "approval_mode": "", "csrf": csrf})
    assert r.status_code == 400 and "JSON" in r.text


def test_key_shown_once(client, state):
    csrf = login(client)
    client.post("/cases", data={"case_id": "C1", "title": "t", "approval_mode": "auto", "csrf": csrf})
    r = client.post("/cases/C1/keys", data={"label": "claude", "csrf": csrf})
    assert r.status_code == 200
    key = re.search(r"sbk_[A-Za-z0-9_\-]+", r.text).group(0)
    assert state.repo.resolve_agent_key(key)["case_id"] == "C1"
    assert "Authorization" in r.text and "8765/mcp" in r.text
    assert key not in client.get("/cases/C1/keys").text


def test_revoke_key(client, state):
    csrf = login(client)
    client.post("/cases", data={"case_id": "C1", "title": "t", "approval_mode": "auto", "csrf": csrf})
    key = state.repo.create_agent_key("C1", "x", "admin")
    kid = state.repo.resolve_agent_key(key)["id"]
    r = client.post(f"/cases/C1/keys/{kid}/revoke", data={"csrf": csrf})
    assert r.status_code == 303 and state.repo.resolve_agent_key(key) is None


def test_login_rate_limited(client):
    page = client.get("/login")
    tok = csrf_of(page.text)
    for _ in range(5):
        client.post("/login", data={"password": "wrong", "csrf": tok})
    r = client.post("/login", data={"password": PW, "csrf": tok})
    assert r.status_code == 429


def test_logout(client):
    csrf = login(client)
    client.post("/logout", data={"csrf": csrf})
    assert client.get("/cases").status_code == 303


def test_password_rules(state):
    from switchboard.util import SwitchboardError
    with pytest.raises(SwitchboardError):
        webauth.set_admin_password(state, "short")
    assert webauth.check_admin_password(state, PW) and not webauth.check_admin_password(state, PW + "x")


def test_settings_cost_model(client, state):
    csrf = login(client)
    r = client.post("/settings", data={"csrf": csrf, "policy": "{}", "cost_model": "m2",
                                       "model_prices": '{"m1": {"input_per_mtok": 1}, "m2": {"input_per_mtok": 2}}'})
    assert r.status_code == 303 and state.repo.get_setting("cost_model") == "m2"
    r = client.post("/settings", data={"csrf": csrf, "policy": "{}", "cost_model": "nope",
                                       "model_prices": '{"m1": {"input_per_mtok": 1}}'})
    assert r.status_code == 400


def test_foreign_host_header_refused_on_admin(state):
    c = TestClient(build(state), base_url="http://evil.example.com", follow_redirects=False)
    assert c.get("/login").status_code == 400


def test_platform_choices_include_real_connectors(client):
    login(client)
    client.post("/cases", data={"case_id": "C9", "title": "t", "approval_mode": "auto",
                                "csrf": csrf_of(client.get("/cases").text)})
    html = client.get("/cases/C9").text
    assert "<option>elastic</option>" in html and "<option>sentinel</option>" in html


def test_every_nav_and_case_link_resolves(client):
    csrf = login(client)
    client.post("/cases", data={"case_id": "C8", "title": "t", "approval_mode": "auto", "csrf": csrf})
    for page in ("/cases", "/cases/C8"):
        for href in set(re.findall(r'href="(/[^"#?]*)', client.get(page).text)):
            if href.startswith("/static"):
                continue
            assert client.get(href).status_code in (200, 303), href


def test_failed_credential_check_shown_plainly(client, state):
    test_create_case_connection_and_credential(client, state)
    conn = state.repo.get_connection("C1", "c1")
    state.repo.set_probe(conn["id"], {"write_capable": None, "identity": None,
                                      "error": "Network error contacting c1: ConnectError"})
    html = client.get("/cases/C1/connections/c1").text
    assert 'role="alert"' in html and "credential check failed: Network error contacting c1" in html


def test_platform_calls_run_off_the_event_loop(client, state, monkeypatch):
    import asyncio
    from switchboard import connectors
    stub = connectors.get("stub")
    seen = []

    def where(fn):
        def wrapped(*a, **k):
            try:
                asyncio.get_running_loop()
                seen.append((fn.__name__, "event loop"))
            except RuntimeError:
                seen.append((fn.__name__, "worker"))
            return fn(*a, **k)
        wrapped.__name__ = fn.__name__
        return wrapped
    monkeypatch.setattr(stub, "sign_in", where(stub.sign_in))
    monkeypatch.setattr(stub, "probe", where(stub.probe))
    test_create_case_connection_and_credential(client, state)
    assert seen and all(w == "worker" for _, w in seen), seen


def test_favicon_linked_and_served(client):
    page = client.get("/login").text
    assert 'rel="icon"' in page and "/static/favicon.ico" in page
    for f in ("favicon.ico", "favicon-32.png", "apple-touch-icon.png"):
        assert client.get(f"/static/{f}").status_code == 200, f


def test_connection_created_from_form_fields(client, state):
    csrf = login(client)
    state.repo.create_case("C1", "t", "manual", "admin")
    page = client.get("/cases/C1").text
    assert 'name="cfg_splunk_url"' in page and 'name="auth_splunk"' in page  # a form per platform, no JSON needed
    r = client.post("/cases/C1/connections", data={
        "csrf": csrf, "name": "spl", "platform": "splunk", "auth_splunk": "session_cookie",
        "cfg_splunk_url": "https://splunk.example.com:8000", "cfg_splunk_mode": "web", "cfg_splunk_locale": "en-GB",
        "cfg_splunk_verify_tls__present": "1", "cfg_splunk_timeout_seconds": "60",
        "cfg_elastic_url": "https://ignored.example.com"})
    assert r.status_code == 303, r.text
    c = state.repo.get_connection("C1", "spl")
    assert c["auth_method"] == "session_cookie"
    assert c["config"] == {"url": "https://splunk.example.com:8000", "mode": "web", "locale": "en-GB",
                           "verify_tls": False, "ca_cert": None, "timeout_seconds": 60.0}
    page = client.get("/cases/C1/connections/spl").text
    assert 'value="https://splunk.example.com:8000"' in page and 'name="pol_max_range_days"' in page


def test_policy_and_headers_from_form_fields(client, state):
    csrf = login(client)
    state.repo.create_case("C1", "t", "manual", "admin")
    state.repo.create_connection("C1", "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    r = client.post("/cases/C1/connections/c1", data={
        "csrf": csrf, "config": '{"url": "https://api.test"}', "user_agent": "",
        "extra_headers": "X-Case: C1\nX-Team: IR", "pol_max_range_days": "7", "pol_concurrency": "",
        "approval_mode": ""})
    assert r.status_code == 303, r.text
    c = state.repo.get_connection("C1", "c1")
    assert c["policy"] == {"max_range_days": 7}
    assert c["caller"]["extra_headers"] == {"X-Case": "C1", "X-Team": "IR"}
    r = client.post("/cases/C1/connections/c1", data={"csrf": csrf, "pol_max_range_days": "seven"})
    assert r.status_code == 400


def test_settings_price_table_rows(client, state):
    csrf = login(client)
    page = client.get("/settings").text
    assert 'value="claude-opus-5-6"' in page  # built-in prices shown as editable rows
    r = client.post("/settings", data={"csrf": csrf, "pol_max_range_days": "14", "cost_model": "my-model",
                                       "price_model_0": "My-Model", "price_in_0": "1.5", "price_out_0": "6",
                                       "price_cache_0": "0.15", "price_model_1": "", "price_in_1": "9"})
    assert r.status_code == 303, r.text
    assert state.repo.get_setting("model_prices") == {"my-model": {"input_per_mtok": 1.5, "output_per_mtok": 6.0,
                                                                   "cache_read_per_mtok": 0.15}}
    assert state.repo.get_setting("policy") == {"max_range_days": 14}
    assert 'name="price_cache_0" value="0.15"' in client.get("/settings").text
    r = client.post("/settings", data={"csrf": csrf, "restore_prices": "on", "cost_model": "",
                                       "price_model_0": "my-model", "price_in_0": "1.5"})
    saved = state.repo.get_setting("model_prices")
    assert r.status_code == 303 and "claude-haiku-5-5" in saved and "gpt-6.2-sol" in saved and "my-model" in saved


def test_key_created_with_model_puts_header_in_snippet(client, state):
    csrf = login(client)
    state.repo.create_case("C1", "t", "manual", "admin")
    r = client.post("/cases/C1/keys", data={"csrf": csrf, "label": "laptop", "model": "claude-opus-5-5"})
    assert r.status_code == 200 and "X-Switchboard-Model" in r.text and "claude-opus-5-5" in r.text
    assert state.repo.list_agent_keys("C1")[0]["model"] == "claude-opus-5-5"


def test_secops_connection_from_form_and_multiline_key_field(client, state):
    csrf = login(client)
    state.repo.create_case("C1", "t", "manual", "admin")
    r = client.post("/cases/C1/connections", data={
        "csrf": csrf, "name": "secops", "platform": "secops", "auth_secops": "service_account",
        "cfg_secops_api": "chronicle", "cfg_secops_region": "eu", "cfg_secops_project_id": "proj",
        "cfg_secops_instance_id": "0b1c-guid", "cfg_secops_api_version": "v1", "cfg_secops_endpoint": ""})
    assert r.status_code == 303, r.text
    c = state.repo.get_connection("C1", "secops")
    assert c["config"]["project_id"] == "proj" and c["config"]["endpoint"] is None
    page = client.get("/cases/C1/connections/secops").text
    assert '<textarea id="service_account-key_json"' in page and "application_default_credentials.json" in page
