import io
import json
import re
import zipfile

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
    st.repo.create_case("C1", "t", "manual", "admin")
    c = st.repo.create_connection("C1", "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    st.repo.put_credential(c["id"], "api_key", {"api_key": "T"}, "admin")
    st.agent = st.repo.resolve_agent_key(st.repo.create_agent_key("C1", "claude", "admin"))
    return st


@pytest.fixture
def client(state):
    c = TestClient(build(state), base_url="http://127.0.0.1:8766", follow_redirects=False)
    page = c.get("/login")
    tok = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    assert c.post("/login", data={"password": PW, "csrf": tok}).status_code == 303
    c.csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/cases").text).group(1)
    return c


def test_dashboard_renders(client, state):
    state.engine.submit(state.agent, "c1", "users", "p")
    r = client.get("/?case=C1")
    assert r.status_code == 200 and "<svg" in r.text and "pending_approval" in r.text


def test_approve_from_ui_runs_query(client, state):
    out = state.engine.submit(state.agent, "c1", "users", "look at users")
    assert out["status"] == "pending_approval"
    page = client.get("/cases/C1/approvals")
    assert "look at users" in page.text and out["query_id"] in page.text
    r = client.post("/cases/C1/approvals", data={"csrf": client.csrf, "action": "approve", "ids": out["query_id"]})
    assert r.status_code == 303
    state.engine.wait("C1", out["query_id"], 5)
    assert state.engine.query_view("C1", out["query_id"])["status"] == "succeeded"
    rec = [x for x in state.auditor.for_case("C1").read_all() if x["action"] == "query.approved"][-1]
    assert rec["actor"] == "admin"


def test_batch_reject_from_ui(client, state):
    b = state.engine.submit_batch(state.agent, "sweep", [{"connection": "c1", "query": "a"},
                                                         {"connection": "c1", "query": "b"}])
    r = client.post("/cases/C1/approvals", data={"csrf": client.csrf, "action": "reject_batch",
                                                 "batch_id": b["batch_id"], "note": "too broad"})
    assert r.status_code == 303
    assert {q["status"] for q in (state.engine.query_view("C1", x["query_id"]) for x in b["items"])} == {"cancelled"}


def test_groups_tree_rendered_nested(client, state):
    g1 = state.repo.create_group("C1", "phase", "Initial access", "", None, "agent")
    g2 = state.repo.create_group("C1", "system", "SystemA", "", g1["id"], "agent")
    q = state.engine.submit(state.agent, "c1", "users", "p", group_id=g2["id"])
    html = client.get("/cases/C1/groups").text
    outer = html.index("Initial access")
    inner = html.index("SystemA")
    assert outer < inner and q["query_id"] in html[inner:]
    assert html.count("<details") >= 2


def test_merge_from_ui(client, state):
    g1 = state.repo.create_group("C1", "hypothesis", "H1", "", None, "agent")
    g2 = state.repo.create_group("C1", "hypothesis", "H1 dup", "", None, "agent")
    q = state.engine.submit(state.agent, "c1", "users", "p", group_id=g2["id"])
    r = client.post(f"/cases/C1/groups/{g2['id']}", data={"csrf": client.csrf, "action": "merge", "into": g1["id"]})
    assert r.status_code == 303
    assert [g["id"] for g in state.repo.list_groups("C1")] == [g1["id"]]
    row = state.db.conn.execute("SELECT group_id FROM query WHERE case_id='C1' AND id=?", (q["query_id"],)).fetchone()
    assert row[0] == g1["id"]


def test_query_detail_and_history(client, state):
    state.repo.update_case("C1", "admin", approval_mode="auto")
    q = state.engine.submit(state.agent, "c1", "users", "who logged in")
    assert q["status"] == "succeeded"
    hist = client.get("/cases/C1/queries?status=succeeded").text
    assert q["query_id"] in hist and "who logged in" in hist
    det = client.get(f"/cases/C1/queries/{q['query_id']}").text
    assert q["evidence_sha256"] in det and "http.request" in det
    ev = client.get(f"/cases/C1/queries/{q['query_id']}/evidence")
    assert ev.status_code == 200 and json.loads(ev.content)["rows"][0]["q"] == "users"
    assert client.get("/cases/C1/queries/Q-999999").status_code == 404


def test_export_contains_head_hash(client, state):
    state.repo.update_case("C1", "admin", approval_mode="auto")
    q = state.engine.submit(state.agent, "c1", "users", "p")
    r = client.get("/cases/C1/export")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    head = json.loads(z.read("head.json"))
    recs = state.auditor.for_case("C1").read_all()
    assert recs[-1]["action"] == "case.export_completed"  # written after the export, so the export ends just before
    assert head["head_hash"] == recs[-1]["prev_hash"] == recs[-2]["hash"]
    assert "audit.jsonl" in names and "queries.csv" in names and "findings.json" in names
    assert f"evidence/{q['evidence_sha256']}.json" in names
    assert "T" not in json.dumps([n for n in names if "secret" in n])


def test_audit_page_and_activity_api(client, state):
    assert "ok" in client.get("/cases/C1/audit").text.lower()
    acts = client.get("/api/activity?case=C1").json()
    assert acts["records"] and all("details" in r for r in acts["records"])
    assert client.get("/api/activity?case=NOPE").status_code == 404


def test_activity_api_requires_login(state):
    c = TestClient(build(state), base_url="http://127.0.0.1:8766", follow_redirects=False)
    assert c.get("/api/activity?case=C1").status_code in (303, 401)


def test_rerun_failed_query_from_ui(client, state):
    with state.db.tx() as c:
        c.execute("INSERT INTO query(id, case_id, connection_id, agent_key_id, tool, query_text, options_json, purpose, "
                  "status, error, created_at) VALUES('Q-000099','C1',?,?,'query','users','{}','who','failed',"
                  "'interrupted by restart','2026-12-30T10:00:00Z')",
                  (state.repo.get_connection("C1", "c1")["id"], state.agent["id"]))
    page = client.get("/cases/C1/queries").text
    assert 'name="ids" value="Q-000099"' in page
    assert "Rerun this query" in client.get("/cases/C1/queries/Q-000099").text
    r = client.post("/cases/C1/queries/Q-000099/rerun", data={"csrf": client.csrf})
    assert r.status_code == 303 and "/cases/C1/queries/Q-" in r.headers["location"]
    new = r.headers["location"].rsplit("/", 1)[1]
    state.engine.wait("C1", new, 5)
    assert state.engine.query_view("C1", new)["status"] == "succeeded"
    assert "Rerun of" in client.get(f"/cases/C1/queries/{new}").text


def test_approvals_inbox_across_cases(client, state):
    state.repo.create_case("C2", "second", "manual", "admin")
    c2 = state.repo.create_connection("C2", "c1", "stub", {"url": "https://api.test"}, "api_key", "admin")
    state.repo.put_credential(c2["id"], "api_key", {"api_key": "T"}, "admin")
    a2 = state.repo.resolve_agent_key(state.repo.create_agent_key("C2", "claude", "admin"))
    q1 = state.engine.submit(state.agent, "c1", "users", "who in C1")["query_id"]
    q2 = state.engine.submit(a2, "c1", "hosts", "which hosts in C2")["query_id"]
    page = client.get("/approvals").text
    assert "who in C1" in page and "which hosts in C2" in page
    assert re.search(r'href="/approvals" class="attention"[^>]*>\s*<span class="lamp-dot"[^>]*></span>Approvals '
                     r'<span class="badge">2<', client.get("/cases").text)
    r = client.post("/cases/C2/approvals", data={"csrf": client.csrf, "action": "approve_all", "ids": [q2],
                                                 "next": "/approvals"})
    assert r.status_code == 303 and r.headers["location"] == "/approvals"
    state.engine.wait("C2", q2, 5)
    assert state.engine.query_view("C2", q2)["status"] == "succeeded"
    assert state.engine.query_view("C1", q1)["status"] == "pending_approval"
    r = client.post("/cases/C1/approvals", data={"csrf": client.csrf, "action": "approve", "ids": q1,
                                                 "next": "https://evil.example.com/"})
    assert r.headers["location"] == "/cases/C1/approvals"  # only local redirects


def test_dashboard_homepage_has_attention_cases_and_live_refresh(client, state):
    state.engine.submit(state.agent, "c1", "users", "waiting one")
    with state.db.tx() as c:
        c.execute("INSERT INTO query(id, case_id, connection_id, agent_key_id, tool, query_text, options_json, purpose, "
                  "status, error, created_at) VALUES('Q-000098','C1',?,?,'query','users','{}','who','failed',"
                  "'interrupted by restart','2026-12-31T09:00:00Z')",
                  (state.repo.get_connection("C1", "c1")["id"], state.agent["id"]))
    page = client.get("/").text
    assert 'id="live"' in page and "Needs attention" in page
    assert 'href="/approvals"' in page and "Q-000098" in page  # rerunnable failure listed
    assert "Cases" in page and 'href="/cases/C1"' in page
    assert "success rate" in page and "?range=7d" in page
    assert "Auto-update" in page
    assert client.get("/?range=24h").status_code == 200 and client.get("/?range=bogus").status_code == 200


def test_query_history_page_renders_once_with_filters(client, state):
    state.engine.submit(state.agent, "c1", "users", "one query")
    page = client.get("/cases/C1/queries").text
    assert page.count("<h1>Query history</h1>") == 1 and page.count("one query") == 1
    assert 'class="filters"' in page and "<nav" in page and len(page) < 50_000


def test_approve_all_only_approves_what_was_shown(client, state):
    q1 = state.engine.submit(state.agent, "c1", "users", "shown")["query_id"]
    page = client.get("/approvals").text
    assert f'name="ids" value="{q1}"' in page
    q2 = state.engine.submit(state.agent, "c1", "hosts", "queued after the page was drawn")["query_id"]
    r = client.post("/cases/C1/approvals", data={"csrf": client.csrf, "action": "approve_all", "ids": [q1],
                                                 "next": "/approvals"})
    assert r.status_code == 303
    state.engine.wait("C1", q1, 5)
    assert state.engine.query_view("C1", q1)["status"] == "succeeded"
    assert state.engine.query_view("C1", q2)["status"] == "pending_approval"


def test_switchboard_on_dashboard_and_case_page(client, state):
    home = client.get("/").text
    assert 'class="board"' in home and "c1" in home
    case = client.get("/cases/C1").text
    assert 'class="board"' in case and "claude" in case


def test_when_filter_shortens_timestamps():
    from switchboard.web.app import when
    assert str(when("2027-01-01T02:05:00.181Z")) == ('<time datetime="2027-01-01T02:05:00.181Z" '
                                                    'title="2027-01-01T02:05:00.181Z">01 Jan 02:05 UTC</time>')
    assert str(when(None)) == "—" and str(when("<x>")) == "&lt;x&gt;"


def test_version_shown_in_the_admin_ui(client):
    import switchboard
    v = f"v{switchboard.__version__}"
    assert v in client.get("/").text and v in client.get("/login").text


def test_query_lists_name_the_agent(client, state):
    bot = state.repo.resolve_agent_key(state.repo.create_agent_key("C1", "hunter-bot", "admin"))
    state.engine.submit(bot, "c1", "users", "who is there")
    for page in ("/", "/cases/C1/queries", "/cases/C1/approvals"):
        html = client.get(page).text
        assert "<th>Agent</th>" in html and "<td>hunter-bot</td>" in html, page
