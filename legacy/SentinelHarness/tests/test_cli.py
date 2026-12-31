import asyncio
import json

import pytest

from sentinel_harness import cli
from sentinel_harness.case import Investigation

CONFIG = """
[tenants.t1]
tenant_id = "11111111-1111-1111-1111-111111111111"
client_id = "44444444-4444-4444-4444-444444444444"
[tenants.t1.workspaces.main]
workspace_id = "22222222-2222-2222-2222-222222222222"
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    (tmp_path / "config.toml").write_text(CONFIG, encoding="utf-8")
    monkeypatch.setenv("SENTINEL_HARNESS_HOME", str(tmp_path))
    return tmp_path


def test_cli_lifecycle(home, capsys):
    cli.main(["init", "--case", "C1", "--tenant", "t1", "--title", "Test"])
    inv = Investigation(home, "C1", channel="mcp")
    hid = inv.propose_hypothesis("x happened", "because", None)

    # pytest's stdin is not a TTY -> decision refused, nothing recorded
    with pytest.raises(SystemExit) as e:
        cli.main(["approve", hid])
    assert e.value.code == 2
    assert inv.state().hypotheses[hid].status == "proposed"

    cli.main(["status"])
    cli.main(["report"])
    assert (home / "investigations" / "C1" / "report.md").exists()
    with pytest.raises(SystemExit) as e:
        cli.main(["verify"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "Integrity: PASS" in out and "x happened" in out


def test_cli_approve_with_tty(home, monkeypatch):
    cli.main(["init", "--case", "C1", "--tenant", "t1", "--title", "Test"])
    inv = Investigation(home, "C1", channel="mcp")
    hid = inv.propose_hypothesis("x", "y", None)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt: "WRONG")
    with pytest.raises(SystemExit):
        cli.main(["approve", hid])
    assert inv.state().hypotheses[hid].status == "proposed"
    monkeypatch.setattr("builtins.input", lambda prompt: hid)
    cli.main(["approve", hid, "--note", "ok"])
    assert inv.state().hypotheses[hid].status == "approved"
    last = inv.audit.entries()[-1]
    assert last["event"] == "hypothesis.approved" and last["channel"] == "cli"


def test_mcp_server_tools_against_active_case(home):
    cli.main(["init", "--case", "C1", "--tenant", "t1", "--title", "Test"])
    from sentinel_harness import server
    server._services.clear()
    out = asyncio.run(server.mcp.call_tool("propose_hypothesis",
                                           {"statement": "s", "rationale": "r"}))
    text = json.dumps(out, default=str)
    assert "H-001" in text
    # not signed in -> query fails cleanly and is logged, no network
    out = asyncio.run(server.mcp.call_tool("run_hunting_query",
                                           {"query": "T | take 1", "purpose": "p"}))
    assert "ERROR" in json.dumps(out, default=str)
    events = [e["event"] for e in Investigation(home, "C1", "cli").audit.entries()]
    assert "hypothesis.proposed" in events and "hunting.requested" in events
    assert "hunting.failed" in events
