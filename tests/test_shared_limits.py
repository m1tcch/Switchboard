"""Connections that reach the same customer platform share one concurrency and rate limit, across cases."""
import threading
import time

import httpx

from fakes import mock_platform, register_stub
from switchboard.connectors import get
from switchboard.engine import Engine
from switchboard.gateway import Gateway


def engine(parts, handler=None):
    return Engine(parts.repo, Gateway(parts.repo, mock_platform(handler)[0]), parts.evidence, wait_seconds=0.01)


def conn(repo, case, name, platform, cfg, method="api_key", policy=None):
    if not any(c["id"] == case for c in repo.list_cases()):
        repo.create_case(case, "t", "auto", "admin")
        if policy is not None:
            repo.update_case(case, "admin", policy=policy)
    return repo.create_connection(case, name, platform, cfg, method, "admin")


def test_instance_keys():
    sp, cs, sen, sec = get("splunk"), get("crowdstrike"), get("sentinel"), get("secops")
    assert sp.instance_key(sp.validate_config({"url": "https://splunk.acme.test:8089"})) == \
        sp.instance_key(sp.validate_config({"url": "https://SPLUNK.acme.test:8089/"}))
    assert cs.instance_key(cs.validate_config({"cloud": "us-1"})) is None  # tenant unknown: own limit
    assert cs.instance_key(cs.validate_config({"cloud": "us-1", "member_cid": "abc123"})) == "crowdstrike:us-1:abc123"
    ws = "11111111-2222-3333-4444-555555555555"
    assert sen.instance_key({"workspace_id": ws}) == f"sentinel:{ws}"
    assert sen.instance_key({"workspace_id": None}) is None
    assert sec.instance_key({"project_id": "p", "instance_id": "i", "region": "us"}) == "secops:p/i"


def test_same_platform_in_two_cases_shares_the_strictest_limit(parts):
    repo = parts.repo
    a = conn(repo, "A", "sp", "splunk", {"url": "https://splunk.acme.test:8089"}, "token", {"concurrency": 4})
    b = conn(repo, "B", "sp", "splunk", {"url": "https://splunk.acme.test:8089"}, "token", {"concurrency": 1})
    c = conn(repo, "C", "sp", "splunk", {"url": "https://other.acme.test:8089"}, "token")
    eng = engine(parts)
    pol = lambda cid, cn: eng.policy_for(repo.get_case(cid), cn)  # noqa: E731
    la, lb, lc = (eng._limiter(x, pol(cid, x)) for cid, x in (("A", a), ("B", b), ("C", c)))
    assert la is lb and la is not lc
    assert la.concurrency == 1  # case B's stricter limit protects the shared Splunk for both cases


def test_closed_cases_no_longer_tighten_the_shared_limit(parts):
    repo = parts.repo
    a = conn(repo, "A", "sp", "splunk", {"url": "https://splunk.acme.test"}, "token", {"concurrency": 3})
    conn(repo, "B", "sp", "splunk", {"url": "https://splunk.acme.test"}, "token", {"concurrency": 1})
    repo.close_case("B", "admin")
    eng = engine(parts)
    assert eng._limiter(a, eng.policy_for(repo.get_case("A"), a)).concurrency == 3


def test_two_cases_never_exceed_the_shared_limit_together(parts, monkeypatch):
    register_stub(monkeypatch)
    state, lock = {"now": 0, "max": 0}, threading.Lock()

    def slow(req):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.2)
        with lock:
            state["now"] -= 1
        return httpx.Response(200, json={"rows": []})

    repo = parts.repo
    for case in ("A", "B"):
        c = conn(repo, case, "c1", "stub", {"url": "https://api.test"}, policy={"concurrency": 1})
        repo.put_credential(c["id"], "api_key", {"api_key": "T"}, "admin")
    eng = engine(parts, slow)
    agents = {cid: repo.resolve_agent_key(repo.create_agent_key(cid, "claude", "admin")) for cid in ("A", "B")}
    ids = [(cid, eng.submit(agents[cid], "c1", f"q{i}", "p")["query_id"]) for i in range(2) for cid in ("A", "B")]
    for cid, qid in ids:
        eng.wait(cid, qid, 10)
    assert state["max"] == 1
