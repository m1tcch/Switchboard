import json
from urllib.parse import parse_qs, urlparse

import httpx
import keyring
import pytest
from keyring.backend import KeyringBackend


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.store = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


DOCS = [
    {"_index": ".ds-logs-windows-2026.06.25", "_id": "doc1",
     "_source": {"@timestamp": "2026-06-25T04:51:51Z", "host": {"name": "cdm-ser-las-02"},
                 "event": {"code": "7045"}, "winlog.event_data.ServiceName": "PAExec-23556-DESKTOP-6CEBN21",
                 "user": {"name": "JakoF-DCAdmin"}}},
    {"_index": ".ds-logs-windows-2026.06.25", "_id": "doc2",
     "_source": {"@timestamp": "2026-06-25T04:52:22Z", "host": {"name": "cdm-ser-las-02"},
                 "event": {"code": "4624"}, "source": {"ip": "10.255.115.1"}}},
]


class FakeElastic:
    def __init__(self):
        self.requests = []

    def es(self, method, path, body):
        p = urlparse(path).path
        if p == "/_security/_authenticate":
            return 200, {"username": "analyst", "roles": ["ir_read"], "authentication_type": "api_key"}
        if p == "/_security/user/_has_privileges":
            return 200, {"username": "analyst", "cluster": {k: False for k in body["cluster"]},
                         "index": {"*": {k: False for k in body["index"][0]["privileges"]}}}
        if p.endswith("/_search"):
            return 200, {"took": 3, "timed_out": False, "hits": {"total": {"value": 2, "relation": "eq"},
                                                                 "hits": DOCS},
                         "aggregations": {"by_host": {"buckets": [{"key": "cdm-ser-las-02", "doc_count": 2}]}}}
        if p.endswith("/_count"):
            return 200, {"count": 2}
        if p == "/_query":
            return 200, {"columns": [{"name": "host.name", "type": "keyword"}, {"name": "c", "type": "long"}],
                         "values": [["cdm-ser-las-02", 2], ["phq-ser-inf-01", 0]]}
        if "/_field_caps" in p:
            return 200, {"fields": {"host.name": {"keyword": {}}, "event.code": {"keyword": {}}}}
        return 404, {"error": {"reason": f"no route {method} {p}"}}

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = json.loads(request.content) if request.content else None
        url = request.url
        if url.path == "/api/console/proxy":
            q = parse_qs(urlparse(str(url)).query)
            status, data = self.es(q["method"][0], q["path"][0], body)
        else:
            status, data = self.es(request.method, url.raw_path.decode(), body)
        return httpx.Response(status, json=data)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("EH_HOME", str(tmp_path / "data"))
    keyring.set_keyring(MemoryKeyring())
    fake = FakeElastic()
    from elastic_harness import session
    monkeypatch.setattr(session, "TRANSPORT", httpx.MockTransport(fake.handler))
    return fake
