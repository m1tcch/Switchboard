"""Hunt packs: ready-made query sets per incident type, per platform, that pass the read-only guards."""
import pytest

from switchboard import connectors, hunts
from switchboard.mcp_app import AgentTools
from switchboard.util import SwitchboardError
from test_rest import state  # noqa: F401  (fixture)


def test_packs_cover_the_incident_types():
    assert {"ransomware", "bec", "oauth_consent", "web_shell"} <= set(hunts.PACKS)
    for name, p in hunts.PACKS.items():
        assert p["title"] and p["description"] and p["mitre"], name
        assert p["queries"], name


@pytest.mark.parametrize("pack,platform,q", [(n, pl, q) for n, p in hunts.PACKS.items()
                                             for pl, qs in p["queries"].items() for q in qs])
def test_every_pack_query_passes_its_platform_guard(pack, platform, q):
    assert platform in connectors.platforms()
    assert q["purpose"] and q["query"]
    connectors.get(platform).check_query(q["query"], dict(q.get("options") or {}))


def test_listing_shows_what_this_case_can_run(state):
    repo = state.repo
    repo.create_connection("CASE1", "spl", "splunk", {"url": "https://splunk.test:8089", "mode": "rest"}, "token",
                           "admin")
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    packs = {p["name"]: p for p in AgentTools(state).hunt_packs(agent)["packs"]}
    assert packs["web_shell"]["connections"] == ["spl"]
    assert packs["web_shell"]["queries"] == len(hunts.PACKS["web_shell"]["queries"]["splunk"])


def test_a_pack_becomes_a_batch_the_agent_can_submit(state):
    repo = state.repo
    repo.update_case("CASE1", approval_mode="manual", actor="admin")
    c = repo.create_connection("CASE1", "spl", "splunk", {"url": "https://splunk.test:8089", "mode": "rest"}, "token",
                               "admin")
    repo.put_credential(c["id"], "token", {"token": "T"}, "admin")
    agent = repo.resolve_agent_key(repo.create_agent_key("CASE1", "claude", "admin"))
    tools = AgentTools(state)
    out = tools.hunt_packs(agent, "ransomware")
    assert out["group"] == {"kind": "hypothesis", "name": hunts.PACKS["ransomware"]["title"]}
    assert {q["connection"] for q in out["batch"]["queries"]} == {"spl"}  # the stub connection has no pack queries
    g = tools.create_group(agent, **out["group"])
    res = tools.submit_batch(agent, group_id=g["id"], **out["batch"])
    assert res["items"] and all(i["status"] == "pending_approval" for i in res["items"]), res


def test_unknown_pack_or_no_matching_connection(state):
    agent = state.repo.resolve_agent_key(state.repo.create_agent_key("CASE1", "claude", "admin"))
    with pytest.raises(SwitchboardError, match="ransomware"):
        AgentTools(state).hunt_packs(agent, "nope")
    with pytest.raises(SwitchboardError, match="no connection"):
        AgentTools(state).hunt_packs(agent, "bec")  # CASE1 has only the stub platform
