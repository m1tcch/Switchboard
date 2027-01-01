import json
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from fakes import platform_fields

from switchboard.connectors import elastic_guard as guard
from switchboard.connectors.elastic import ElasticConnector
from switchboard.engine import Engine
from switchboard.gateway import Gateway

DOCS = [
    {"_index": ".ds-logs-windows-2026.06.25", "_id": "doc1",
     "_source": {"@timestamp": "2026-06-25T04:51:51Z", "host": {"name": "cdm-ser-las-02"},
                 "event": {"code": "7045"}, "winlog.event_data.ServiceName": "PAExec-23556",
                 "user": {"name": "JakoF-DCAdmin"}}},
    {"_index": ".ds-logs-windows-2026.06.25", "_id": "doc2",
     "_source": {"@timestamp": "2026-06-25T04:52:22Z", "host": {"name": "cdm-ser-las-02"},
                 "event": {"code": "4624"}, "source": {"ip": "10.255.115.1"}}},
]


class FakeElastic:
    def __init__(self, write_capable=False):
        self.requests = []
        self.write_capable = write_capable

    def es(self, method, path, body):
        p = urlparse(path).path
        if p == "/_security/_authenticate":
            return 200, {"username": "analyst", "roles": ["ir_read"], "authentication_type": "api_key"}
        if p == "/_security/user/_has_privileges":
            w = self.write_capable
            return 200, {"username": "analyst", "cluster": {k: (w and k == "manage") for k in body["cluster"]},
                         "index": {"*": {k: False for k in body["index"][0]["privileges"]}}}
        if p == "/_security/oauth2/token":
            return 200, {"access_token": "AT1", "refresh_token": "RT1", "expires_in": 1200}
        if p.endswith("/_search"):
            return 200, {"took": 3, "hits": {"total": {"value": 2, "relation": "eq"}, "hits": DOCS},
                         "aggregations": {"by_host": {"buckets": [{"key": "cdm-ser-las-02", "doc_count": 2,
                                                                   "uniq": {"value": 5}}]}}}
        if p.endswith("/_count"):
            return 200, {"count": 2}
        if p.endswith("/_eql/search"):
            self.eql_body = body
            return 200, {"took": 2, "hits": {"total": {"value": 2}, "sequences": [
                {"join_keys": ["cdm-ser-las-02"], "events": [{"_index": "logs-a", "_id": "e1", "_source": DOCS[0]["_source"]},
                                                          {"_index": "logs-a", "_id": "e2", "_source": DOCS[1]["_source"]}]}]}}
        if p == "/_query":
            return 200, {"columns": [{"name": "host.name", "type": "keyword"}, {"name": "c", "type": "long"}],
                         "values": [["cdm-ser-las-02", 2], ["phq-ser-inf-01", 0]]}
        if "/_field_caps" in p:
            return 200, {"fields": {"host.name": {"keyword": {"searchable": True, "aggregatable": True}}}}
        if p.startswith("/_cat/indices"):
            return 200, [{"index": "logs-a", "docs.count": "10"}]
        return 404, {"error": {"reason": f"no route {method} {p}"}}

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = json.loads(request.content) if request.content else None
        if request.url.path == "/internal/security/login":
            return httpx.Response(200, headers={"set-cookie": "sid=Fe26.2**abc; Path=/; HttpOnly"})
        if request.url.path == "/api/console/proxy":
            q = parse_qs(urlparse(str(request.url)).query)
            status, data = self.es(q["method"][0], q["path"][0], body)
        else:
            status, data = self.es(request.method, request.url.raw_path.decode(), body)
        return httpx.Response(status, json=data)


# ------------------------------------------------------------------ guard (ported)
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/logs-*/_search", {"query": {"match_all": {}}}),
    ("GET", "/_cat/indices/logs-*", None),
    ("POST", "/_query", {"query": "FROM logs-* | LIMIT 1"}),
    ("GET", "/.ds-logs-x/_doc/abc%2Fdef", None),
    ("POST", "/logs-*,-logs-old/_count", {"query": {"term": {"a": 1}}}),
    ("POST", "/logs-*/_eql/search", {"query": "process where process.name == \"x\"", "size": 10}),
    ("GET", "/_data_stream/logs-*", None),
])
def test_guard_allows_reads(method, path, body):
    guard.check_request(method, path, None, body)


@pytest.mark.parametrize("method,path,body", [
    ("DELETE", "/logs-x", None),
    ("PUT", "/logs-x/_doc/1", {"a": 1}),
    ("POST", "/logs-x/_doc", {"a": 1}),
    ("POST", "/_bulk", None),
    ("POST", "/logs-*/_delete_by_query", {"query": {}}),
    ("POST", "/logs-*/_update_by_query", {"query": {}}),
    ("POST", "/_reindex", {}),
    ("POST", "/_security/api_key", {}),
    ("PUT", "/_cluster/settings", {}),
    ("DELETE", "/_search", None),
    ("POST", "/logs-*/_search", {"pit": {"id": "x"}}),
    ("POST", "/_query", {"query": "DROP everything"}),
    ("GET", "/_security/../logs-x/_doc/1", None),
    ("POST", "/_snapshot/repo/snap/_restore", {}),
    ("POST", "/logs-*/_search", {"aggs": {"all": {"global": {}, "aggs": {"n": {"value_count": {"field": "x"}}}}}}),
    ("POST", "/logs-*/_search", {"aggs": {"h": {"terms": {"field": "host"}, "aggs": {"g": {"global": {}}}}}}),
    ("POST", "/logs-*/_eql/search", {"query": "any where true", "keep_on_completion": True}),
    ("DELETE", "/_eql/search/abc", None),
])
def test_guard_blocks_writes(method, path, body):
    with pytest.raises(guard.ReadOnlyViolation):
        guard.check_request(method, path, None, body)


def test_kibana_inner_path_guarded():
    c = ElasticConnector()
    with pytest.raises(guard.ReadOnlyViolation):
        c.check_http("POST", "https://kb.test/api/console/proxy", {"path": "/logs-x", "method": "DELETE"}, None)
    assert c.check_http("POST", "https://kb.test/api/console/proxy",
                        {"path": "/logs-*/_count", "method": "POST"}, {"query": {"match_all": {}}})
    with pytest.raises(guard.ReadOnlyViolation):
        c.check_http("GET", "https://kb.test/api/console/proxy", {"path": "/logs-*/_count", "method": "POST"}, None)


def test_check_query_rejects_bad_body_and_index():
    c = ElasticConnector()
    from switchboard.util import Refused
    with pytest.raises(Refused):
        c.check_query('{"pit": {"id": "x"}}', {"index": "logs-*"})
    with pytest.raises(Refused):
        c.check_query('{"query": {}}', {"index": "_security"})
    with pytest.raises(Refused):
        c.check_query('not json', {"index": "logs-*"})
    with pytest.raises(Refused):
        c.check_query("DROP x", {"language": "esql"})


# ------------------------------------------------------------------ through the engine
def make(parts, monkeypatch, mode="elasticsearch", secret=None, fake=None):
    fake = fake or FakeElastic()
    repo = parts.repo
    repo.create_case("CASE1", "t", "auto", "admin")
    url = "https://es.test:9200" if mode == "elasticsearch" else "https://kb.test"
    conn = repo.create_connection("CASE1", "es", "elastic", {"url": url, "mode": mode},
                                  "api_key" if not secret else "session_cookie", "admin")
    repo.put_credential(conn["id"], "api_key", secret or {"type": "apikey", "value": "aWQ6c2VjcmV0"}, "admin")
    eng = Engine(repo, Gateway(repo, httpx.MockTransport(fake.handler)), parts.evidence, wait_seconds=5)
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    return eng, agent, fake


def test_dsl_time_filter_injected(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", json.dumps({"query": {"term": {"event.code": "7045"}}, "size": 10}), "svc installs",
                     time_from="2026-06-25T00:00:00Z", time_to="2026-06-26T00:00:00Z", options={"index": "logs-*"})
    assert out["status"] == "succeeded", out
    body = json.loads(fake.requests[-1].content)
    f = body["query"]["bool"]["filter"]
    assert {"range": {"@timestamp": {"gte": "2026-06-25T00:00:00Z", "lte": "2026-06-26T00:00:00Z",
                                     "format": "strict_date_optional_time"}}} in f
    assert body["query"]["bool"]["must"] == [{"term": {"event.code": "7045"}}]
    h = fake.requests[-1].headers
    assert h["authorization"] == "ApiKey aWQ6c2VjcmV0" and "Chrome/" in h["user-agent"]


def test_hits_normalised_rows(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", "{}", "p", options={"index": "logs-*"})
    hit = out["rows"][0]
    assert hit["_id"] == "doc1" and hit["host.name"] == "cdm-ser-las-02" and hit["user.name"] == "JakoF-DCAdmin"
    assert hit["winlog.event_data.ServiceName"] == "PAExec-23556"
    assert out["stats"]["total_hits"] == {"value": 2, "relation": "eq"}


def test_aggs_normalised_rows(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", '{"size": 0, "aggs": {"by_host": {"terms": {"field": "host.name"}}}}', "p",
                     options={"index": "logs-*"})
    agg = [r for r in out["rows"] if "agg" in r]
    assert agg == [{"agg": "by_host", "key": "cdm-ser-las-02", "doc_count": 2, "uniq": 5}]


def test_esql_time_filter_injected(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", "FROM logs-* | STATS c = COUNT(*) BY host.name", "p", time_from="-1h",
                     options={"language": "esql"})
    body = json.loads(fake.requests[-1].content)
    assert body["filter"]["range"]["@timestamp"]["gte"] and body["query"].startswith("FROM")
    assert platform_fields(out["rows"]) == [{"host.name": "cdm-ser-las-02", "c": 2}, {"host.name": "phq-ser-inf-01", "c": 0}]


def test_count(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", '{"query": {"match_all": {}}}', "p", options={"index": "logs-*", "language": "count"})
    assert out["rows"] == [{"count": 2}]


def test_kibana_proxy_mode_and_cookie(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch, mode="kibana",
                            secret={"type": "cookie", "cookie_name": "sid", "value": "Fe26.2**abc"})
    out = eng.submit(agent, "es", "{}", "p", options={"index": "logs-*", "language": "count"})
    assert out["status"] == "succeeded", out
    req = fake.requests[-1]
    assert req.url.path == "/api/console/proxy" and req.url.params["method"] == "POST"
    assert req.url.params["path"].startswith("/logs-*/_count") and req.headers["kbn-xsrf"] == "true"
    assert req.headers["cookie"] == "sid=Fe26.2**abc" and "authorization" not in req.headers


def test_describe_and_get_document(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    out = eng.submit(agent, "es", "indices", "p", tool="describe")
    assert out["rows"][0]["index"] == "logs-a"
    out = eng.submit(agent, "es", "fields", "p", tool="describe", options={"index": "logs-*"})
    assert out["rows"][0]["field"] == "host.name"


def test_probe_write_capable_flagged(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch, fake=FakeElastic(write_capable=True))
    conn = parts.repo.get_connection("CASE1", "es")
    p = ElasticConnector().probe(eng.gateway.context(conn))
    assert p["write_capable"] is True and p["identity"] == "analyst"


def test_basic_es_gets_bearer_not_password():
    fake = FakeElastic()
    http = httpx.Client(transport=httpx.MockTransport(fake.handler))
    c = ElasticConnector()
    conn = {"config": c.validate_config({"url": "https://es.test", "mode": "elasticsearch"})}
    sec = c.sign_in(conn, "basic", {"username": "u", "password": "pw-123"}, http)
    assert sec["type"] == "bearer" and sec["access_token"] == "AT1" and "pw-123" not in json.dumps(sec)


def test_kibana_login_stores_sid_only():
    fake = FakeElastic()
    http = httpx.Client(transport=httpx.MockTransport(fake.handler))
    c = ElasticConnector()
    conn = {"config": c.validate_config({"url": "https://kb.test", "mode": "kibana"})}
    sec = c.sign_in(conn, "basic", {"username": "u", "password": "pw-123"}, http)
    assert sec == {"type": "cookie", "cookie_name": "sid", "value": "Fe26.2**abc", "username": "u",
                   "obtained_at": sec["obtained_at"]}


def test_eql_sequence_rows_and_time_filter(parts, monkeypatch):
    eng, agent, fake = make(parts, monkeypatch)
    q = 'sequence by host.name [process where event.code == "7045"] [authentication where true]'
    out = eng.submit(agent, "es", q, "service install then logon", "-1h", options={"language": "eql", "index": "logs-*"})
    assert out["status"] == "succeeded", out
    assert [r["_id"] for r in out["rows"]] == ["e1", "e2"]
    assert out["rows"][0]["sequence"] == 0 and out["rows"][1]["join_keys"] == ["cdm-ser-las-02"]
    assert fake.eql_body["query"] == q and "range" in json.dumps(fake.eql_body["filter"])


def test_eql_needs_index_and_text():
    from switchboard.util import Refused
    c = ElasticConnector()
    with pytest.raises(Refused):
        c.check_query("process where true", {"language": "eql"})
    with pytest.raises(Refused):
        c.check_query("  ", {"language": "eql", "index": "logs-*"})


def test_every_connector_gives_hunting_examples():
    from switchboard import connectors
    for name in connectors.platforms():
        ex = connectors.get(name).examples
        assert len(ex) >= 3 and all(e.get("purpose") and e.get("query") for e in ex), name
        for e in ex:  # a starter the guard refuses would teach the agent the wrong thing
            connectors.get(name).check_query(e["query"], e.get("options") or {})
