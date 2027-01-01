import base64
import json
import time
from urllib.parse import parse_qs

import httpx
import pytest

from fakes import platform_fields
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from switchboard.connectors import secops
from switchboard.connectors.secops import SecOpsConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway
from switchboard.policy import TimeRange
from switchboard.util import AuthRequired, Refused, SwitchboardError

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SA = {"type": "service_account", "client_email": "ir-reader@proj.iam.gserviceaccount.com", "private_key_id": "k1",
      "private_key": KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).decode(),
      "token_uri": "https://oauth2.googleapis.com/token"}
ADC = {"type": "authorized_user", "client_id": "cid.apps.googleusercontent.com", "client_secret": "cs",
       "refresh_token": "1//rt"}
CHRON = {"api": "chronicle", "region": "eu", "project_id": "proj", "instance_id": "0b1c-guid"}
BACK = {"api": "backstory", "region": "europe"}
INST = "/v1/projects/proj/locations/eu/instances/0b1c-guid"
EVENTS = [{"name": "ev1", "udm": {"metadata": {"eventType": "USER_LOGIN", "eventTimestamp": "2026-12-30T10:00:00Z"},
                                   "principal": {"user": {"userid": "alice"}}}},
          {"name": "ev2", "udm": {"metadata": {"eventType": "USER_LOGIN"}, "principal": {"user": {"userid": "bob"}}}}]


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeGoogle:
    def __init__(self, stats=False, more=False, fail_401_once=False):
        self.requests: list[httpx.Request] = []
        self.tokens = 0
        self.assertions: list[dict] = []
        self.stats, self.more, self.fail_401_once = stats, more, fail_401_once

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url, q = request.url, dict(request.url.params)
        if url.host == "oauth2.googleapis.com":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            if form.get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer":
                head, body, sig = form["assertion"].split(".")
                KEY.public_key().verify(_b64d(sig), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
                self.assertions.append(json.loads(_b64d(body)))
            elif not (form.get("grant_type") == "refresh_token" and form.get("refresh_token") == "1//rt"):
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.tokens += 1
            return httpx.Response(200, json={"access_token": f"ya29.t{self.tokens}", "expires_in": 3599})
        if self.fail_401_once:
            self.fail_401_once = False
            return httpx.Response(401, json={"error": {"code": 401, "status": "UNAUTHENTICATED"}})
        if url.path == f"{INST}:udmSearch":
            if self.stats:
                return httpx.Response(200, json={"stats": {"results": [
                    {"column": "user", "values": [{"value": {"stringVal": "alice"}}, {"value": {"stringVal": "bob"}}]},
                    {"column": "logins", "values": [{"value": {"int64Val": "7"}}, {"value": {"int64Val": "2"}}]}],
                    "tooManyResults": False}})
            return httpx.Response(200, json={"events": EVENTS, "moreDataAvailable": self.more})
        if url.host == "europe-backstory.googleapis.com" and url.path == "/v1/events:udmSearch":
            return httpx.Response(200, json={"events": EVENTS[:1], "moreDataAvailable": False})
        if url.path == f"{INST}/rules":
            return httpx.Response(200, json={"rules": [{"name": f"{INST[1:]}/rules/ru_1", "displayName": "Odd logon",
                                                        "severity": {"displayName": "HIGH"}, "text": "rule x {}"}]})
        return httpx.Response(404, json={"error": {"message": f"no route {url.path}"}})


@pytest.fixture
def fake(monkeypatch):
    f = FakeGoogle()
    monkeypatch.setattr(secops, "TOKEN_TRANSPORT", httpx.MockTransport(f.handler))
    return f


def conn(cfg=CHRON):
    return {"name": "secops", "platform": "secops", "config": SecOpsConnector().validate_config(dict(cfg)),
            "caller": None}


# ------------------------------------------------------------------ config and guard
def test_config_hosts_and_validation():
    c = SecOpsConnector()
    assert c.base_hosts(c.validate_config(dict(CHRON))) == {"eu-chronicle.googleapis.com"}
    assert c.base_hosts(c.validate_config({"api": "backstory", "region": "us"})) == {"backstory.googleapis.com"}
    assert c.base_hosts(c.validate_config(dict(BACK))) == {"europe-backstory.googleapis.com"}
    assert c.base_hosts(c.validate_config({**CHRON, "endpoint": "europe-west2-chronicle.googleapis.com"})) == \
        {"europe-west2-chronicle.googleapis.com"}
    for bad in ({**CHRON, "project_id": ""}, {**CHRON, "instance_id": "a/b"}, {**CHRON, "endpoint": "evil.example.com"},
                {**CHRON, "region": "eu/../x"}, {"api": "other"}):
        with pytest.raises(SwitchboardError):
            c.validate_config(bad)


def test_query_guard_and_costly():
    c = SecOpsConnector()
    c.check_query('principal.user.userid = "alice"', {"limit": 500})
    for q, opts in (("  ", {}), ('a = "b"', {"limit": 0}), ('a = "b"', {"limit": 20000}),
                    ('a = "b"', {"queryDialect": "SQL"})):
        with pytest.raises(Refused):
            c.check_query(q, opts)
    assert c.is_costly(None, '"evil.example.com"', {})  # raw text: scans every event in range
    assert not c.is_costly(None, 'metadata.event_type = "USER_LOGIN" and principal.user.userid = "alice"', {})


def test_allow_list():
    c = SecOpsConnector()
    h = "https://eu-chronicle.googleapis.com"
    ok = {"query": "a = 1", "timeRange.startTime": "x", "timeRange.endTime": "y", "limit": 10}
    assert c.check_http("GET", f"{h}{INST}:udmSearch", ok, None) == "udm_search"
    assert c.check_http("GET", f"{h}{INST}/rules", {"pageSize": 100}, None) == "rules.list"
    assert c.check_http("GET", "https://europe-backstory.googleapis.com/v1/events:udmSearch",
                        {"query": "a = 1", "time_range.start_time": "x", "time_range.end_time": "y", "limit": 1},
                        None) == "legacy.udm_search"
    for method, url, params in [
        ("POST", f"{h}{INST}:udmSearch", ok),
        ("POST", f"{h}{INST}/rules", None),
        ("POST", f"{h}{INST}/rules/ru_1:enable", None),
        ("DELETE", f"{h}{INST}/rules/ru_1", None),
        ("GET", f"{h}{INST}/dataAccessScopes", None),
        ("GET", f"{h}{INST}:udmSearch", {**ok, "queryDialect": "SQL"}),
        ("GET", f"{h}{INST}:udmSearch?query=x", None),
        ("GET", f"http://eu-chronicle.googleapis.com{INST}:udmSearch", ok),
        ("POST", "https://europe-backstory.googleapis.com/v2/detect/rules", None),
    ]:
        with pytest.raises(Refused):
            c.check_http(method, url, params, None)


# ------------------------------------------------------------------ sign-in and tokens
def test_service_account_sign_in_signs_a_jwt_for_the_api_scope(fake):
    c = SecOpsConnector()
    cred = c.sign_in(conn(), "service_account", {"key_json": json.dumps(SA)}, None)
    assert cred["type"] == "service_account" and cred["key"]["client_email"] == SA["client_email"]
    a = fake.assertions[-1]
    assert a["iss"] == SA["client_email"] and a["aud"] == "https://oauth2.googleapis.com/token"
    assert a["scope"] == "https://www.googleapis.com/auth/cloud-platform" and a["exp"] - a["iat"] == 3600
    c.sign_in(conn(BACK), "service_account", {"key_json": json.dumps(SA)}, None)
    assert fake.assertions[-1]["scope"] == "https://www.googleapis.com/auth/chronicle-backstory"
    with pytest.raises(SwitchboardError):
        c.sign_in(conn(), "service_account", {"key_json": "{not json"}, None)
    with pytest.raises(SwitchboardError):
        c.sign_in(conn(), "service_account", {"key_json": json.dumps(ADC)}, None)


def test_tokens_are_cached_then_renewed_and_pasted_tokens_expire(fake):
    c = SecOpsConnector()
    cred = c.sign_in(conn(), "user_adc", {"adc_json": json.dumps(ADC)}, None)
    m = c.auth(cred, conn())
    assert m.headers["Authorization"] == f"Bearer {cred['access_token']}" and m.updated_secret is None
    stale = {**cred, "expires_at": time.time() - 5}
    m = c.auth(stale, conn())
    assert m.updated_secret and m.updated_secret["access_token"] != cred["access_token"]
    assert m.headers["Authorization"] == f"Bearer {m.updated_secret['access_token']}"
    pasted = c.sign_in(conn(), "access_token", {"access_token": "ya29.a0AfB_pasted-token-value"}, None)
    assert c.auth(pasted, conn()).headers["Authorization"] == "Bearer ya29.a0AfB_pasted-token-value"
    with pytest.raises(AuthRequired):
        c.auth({**pasted, "expires_at": time.time() - 5}, conn())
    assert c.refresh(pasted, conn(), None) is None
    assert c.refresh(cred, conn(), None)["access_token"].startswith("ya29.t")


# ------------------------------------------------------------------ through the engine
def make(parts, monkeypatch, cfg=CHRON, fake=None):
    fake = fake or FakeGoogle()
    t = httpx.MockTransport(fake.handler)
    monkeypatch.setattr(secops, "TOKEN_TRANSPORT", t)
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    c = repo.create_connection("CASE1", "secops", "secops", dict(cfg), "service_account", "admin")
    repo.put_credential(c["id"], "service_account", SecOpsConnector().sign_in(
        repo.get_connection("CASE1", "secops"), "service_account", {"key_json": json.dumps(SA)}, None), "admin")
    eng = Engine(repo, Gateway(repo, t), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent, fake


def test_udm_search_rows_params_and_truncation(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch, fake=FakeGoogle(more=True))
    out = eng.submit(agent, "secops", 'metadata.event_type = "USER_LOGIN"', "logons",
                     "2026-12-29T00:00:00Z", "2026-12-30T00:00:00Z", {"limit": 50})
    assert out["status"] == "succeeded", out
    assert [r["principal.user.userid"] for r in out["rows"]] == ["alice", "bob"] and out["rows"][0]["_name"] == "ev1"
    req = [r for r in fake.requests if r.url.path.endswith(":udmSearch")][-1]
    p = dict(req.url.params)
    assert p == {"query": 'metadata.event_type = "USER_LOGIN"', "timeRange.startTime": "2026-12-29T00:00:00Z",
                 "timeRange.endTime": "2026-12-30T00:00:00Z", "limit": "50"}
    assert req.headers["authorization"].startswith("Bearer ya29.")
    assert eng.query_view("CASE1", out["query_id"])["stats"]["more_data_available"] is True


def test_stats_search_becomes_rows(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch, fake=FakeGoogle(stats=True))
    out = eng.submit(agent, "secops", 'metadata.event_type = "USER_LOGIN" match: principal.user.userid '
                                      'outcome: $logins = count(metadata.id)', "count logons", "-1d")
    assert out["status"] == "succeeded", out
    assert platform_fields(out["rows"]) == [{"user": "alice", "logins": "7"}, {"user": "bob", "logins": "2"}]


def test_legacy_backstory_search_and_window(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch, cfg=BACK)
    out = eng.submit(agent, "secops", 'principal.ip = "10.0.0.5"', "host", "-2d")
    assert out["status"] == "succeeded", out
    req = [r for r in fake.requests if r.url.path == "/v1/events:udmSearch"][-1]
    assert set(dict(req.url.params)) == {"query", "time_range.start_time", "time_range.end_time", "limit"}
    from datetime import datetime, timedelta, timezone
    end = datetime(2026, 12, 30, tzinfo=timezone.utc)
    cfg = SecOpsConnector().validate_config(dict(BACK))
    secops.check_window(cfg, TimeRange(end - timedelta(days=90), end))
    with pytest.raises(Refused):
        secops.check_window(cfg, TimeRange(end - timedelta(days=91), end))


def test_401_renews_the_token_once(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch, fake=FakeGoogle(fail_401_once=True))
    before = fake.tokens
    out = eng.submit(agent, "secops", 'principal.user.userid = "alice"', "who", "-1h")
    assert out["status"] == "succeeded", out
    assert fake.tokens == before + 1


def test_describe_rules(parts, monkeypatch):
    eng, agent, _ = make(parts, monkeypatch)
    out = eng.submit(agent, "secops", "rules", "list rules", tool="describe")
    assert out["status"] == "succeeded", out
    assert out["rows"][0]["displayName"] == "Odd logon" and "text" not in out["rows"][0]
