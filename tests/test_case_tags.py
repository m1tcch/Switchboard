"""Optional case tags: TLP, legal privilege and the client's primary country. They label, and the agent is told."""
import pytest

from test_web_views import client, state  # noqa: F401  (fixtures)
from switchboard.util import SwitchboardError


def test_tags_are_stored_checked_and_cleared(parts):
    repo = parts.repo
    repo.create_case("C7", "t", "auto", "admin")
    c = repo.get_case("C7")
    assert (c["tlp"], c["privileged"], c["country"], c["marking"]) == (None, False, None, "")
    c = repo.update_case("C7", "admin", tlp="amber+strict", privileged=True, country="de")
    assert (c["tlp"], c["privileged"], c["country"]) == ("AMBER+STRICT", True, "DE")
    assert c["country_name"] == "Germany"
    assert c["marking"] == "TLP:AMBER+STRICT · Legally privileged"
    for bad in ({"tlp": "PURPLE"}, {"country": "XX"}, {"country": "Germany"}):
        with pytest.raises(SwitchboardError):
            repo.update_case("C7", "admin", **bad)
    c = repo.update_case("C7", "admin", tlp="", privileged=False, country="")
    assert (c["tlp"], c["privileged"], c["country"], c["marking"]) == (None, False, None, "")
    rec = [r for r in parts.auditor.for_case("C7").read_all() if r["action"] == "case.updated"][0]
    assert rec["details"]["tlp"] == "AMBER+STRICT" and rec["details"]["country"] == "DE"


def test_agent_status_carries_the_tags_and_a_handling_note(state):
    from switchboard.mcp_app import AgentTools as Tools
    state.repo.update_case("C1", "admin", tlp="RED", privileged=True, country="NZ")
    out = Tools(state).status(state.agent)
    case = out["case"]
    assert (case["tlp"], case["legal_privilege"], case["country"]) == ("RED", True, "NZ")
    assert case["country_name"] == "New Zealand"
    assert "TLP:RED" in case["handling"] and "privileged" in case["handling"].lower()


def test_untagged_case_tells_the_agent_nothing_extra(state):
    from switchboard.mcp_app import AgentTools as Tools
    case = Tools(state).status(state.agent)["case"]
    assert case["tlp"] is None and case["handling"] == ""


def test_tags_on_the_case_forms_and_pages(client, state):
    r = client.post("/cases", data={"csrf": client.csrf, "case_id": "C8", "title": "x", "approval_mode": "auto",
                                    "tlp": "GREEN", "country": "AU", "privileged": "on"})
    assert r.status_code == 303
    c = state.repo.get_case("C8")
    assert (c["tlp"], c["country"], c["privileged"]) == ("GREEN", "AU", True)
    page = client.get("/cases/C8").text
    assert "TLP:GREEN" in page and "Australia" in page and "Legally privileged" in page
    assert "TLP:GREEN" in client.get("/cases").text
    r = client.post("/cases/C8/settings", data={"csrf": client.csrf, "title": "x", "approval_mode": "auto",
                                                "tlp": "", "country": "AU", "privileged__present": "1"})
    assert r.status_code == 303
    c = state.repo.get_case("C8")
    assert c["tlp"] is None and c["privileged"] is False and c["country"] == "AU"
