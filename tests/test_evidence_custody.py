"""Evidence at rest (per-case key), signed exports with an optional RFC 3161 timestamp, and export-then-purge."""
import base64
import hashlib
import io
import json
import zipfile

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from test_web_views import client, state  # noqa: F401  (fixtures)
from switchboard import export
from switchboard.evidence import EvidenceError, EvidenceStore
from switchboard.util import canonical_json, sha256_hex

DOC = {"columns": ["user"], "rows": [{"user": "svc_backup_secret_marker"}]}


@pytest.fixture
def store(parts):
    return EvidenceStore(parts.settings.home / "evidence", parts.secrets)


def test_evidence_is_encrypted_per_case_and_still_content_addressed(store, parts):
    sha = store.save("C1", DOC)
    assert sha == sha256_hex(canonical_json(DOC))
    files = list((parts.settings.home / "evidence" / "C1").iterdir())
    assert len(files) == 1 and b"svc_backup_secret_marker" not in files[0].read_bytes()
    assert store.load("C1", sha) == DOC and store.raw("C1", sha) == canonical_json(DOC)
    assert parts.secrets.exists("evkey:C1")


def test_tampered_or_moved_evidence_is_refused(store, parts):
    sha = store.save("C1", DOC)
    f = next((parts.settings.home / "evidence" / "C1").iterdir())
    other = parts.settings.home / "evidence" / "C2"
    other.mkdir(parents=True)
    (other / f.name).write_bytes(f.read_bytes())
    store.save("C2", {"x": 1})  # C2 gets its own key
    with pytest.raises(EvidenceError):
        store.load("C2", sha)  # another case's key cannot open it
    f.chmod(0o600)
    data = bytearray(f.read_bytes())
    data[-1] ^= 1
    f.write_bytes(bytes(data))
    with pytest.raises(EvidenceError):
        store.load("C1", sha)


def test_plain_evidence_from_older_versions_still_loads(store, parts):
    data = canonical_json(DOC)
    sha = sha256_hex(data)
    d = parts.settings.home / "evidence" / "C1"
    d.mkdir(parents=True)
    (d / f"{sha}.json").write_bytes(data)
    assert store.load("C1", sha) == DOC


def test_purge_deletes_files_and_key(store, parts):
    sha = store.save("C1", DOC)
    store.save("C1", {"y": 2})
    assert store.purge("C1") == 2
    assert not parts.secrets.exists("evkey:C1")
    with pytest.raises(EvidenceError):
        store.load("C1", sha)


# ------------------------------------------------------------------ signed export
def _export(client, state):
    qid = state.engine.submit(state.agent, "c1", "users", "p")["query_id"]
    state.engine.approve("C1", [qid], "admin")
    state.engine.wait("C1", qid, 5)
    r = client.get("/cases/C1/export")
    assert r.status_code == 200
    return r.content


def test_export_is_signed_and_verifies(client, state):
    data = _export(client, state)
    z = zipfile.ZipFile(io.BytesIO(data))
    names = set(z.namelist())
    assert {"manifest.json", "manifest.sig", "signing_key.pem", "audit.jsonl", "queries.csv"} <= names
    manifest = json.loads(z.read("manifest.json"))
    for name, digest in manifest["files"].items():
        assert hashlib.sha256(z.read(name)).hexdigest() == digest
    assert any(n.startswith("evidence/") for n in manifest["files"])
    key = load_pem_public_key(z.read("signing_key.pem"))
    key.verify(base64.b64decode(z.read("manifest.sig")), z.read("manifest.json"))  # raises if bad
    res = export.verify_export(data)
    assert res["ok"] and res["fingerprint"] == manifest["signing_key_fingerprint"]
    srv = [r for r in state.auditor.server().read_all() if r["action"] == "export.signed"]
    assert srv and srv[-1]["details"]["fingerprint"] == res["fingerprint"]


def test_tampered_export_fails_verification(client, state):
    data = _export(client, state)
    zin = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zout:
        for n in zin.namelist():
            body = zin.read(n)
            zout.writestr(n, body + b"\n" if n == "queries.csv" else body)
    res = export.verify_export(buf.getvalue())
    assert not res["ok"] and any("queries.csv" in p for p in res["problems"])


def test_export_gets_a_trusted_timestamp_when_configured(client, state, monkeypatch):
    seen = {}

    def tsa(request: httpx.Request) -> httpx.Response:
        seen["ct"], seen["body"] = request.headers["content-type"], request.content
        # TimeStampResp ::= SEQUENCE { status PKIStatusInfo ::= SEQUENCE { status INTEGER 0 }, token ... }
        return httpx.Response(200, content=bytes.fromhex("3009" "3003020100" "0402abcd"),
                              headers={"content-type": "application/timestamp-reply"})

    monkeypatch.setenv("SWITCHBOARD_TSA_URL", "https://tsa.example.test/tsr")
    monkeypatch.setattr(export, "TSA_TRANSPORT", httpx.MockTransport(tsa))
    data = _export(client, state)
    z = zipfile.ZipFile(io.BytesIO(data))
    assert "manifest.tsr" in z.namelist() and seen["ct"] == "application/timestamp-query"
    digest = hashlib.sha256(z.read("manifest.json")).digest()
    assert digest in seen["body"]  # only the hash leaves Switchboard
    assert export.verify_export(data)["timestamped"] is True


def test_failed_timestamp_does_not_block_the_export(client, state, monkeypatch):
    monkeypatch.setenv("SWITCHBOARD_TSA_URL", "https://tsa.example.test/tsr")
    monkeypatch.setattr(export, "TSA_TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(503)))
    z = zipfile.ZipFile(io.BytesIO(_export(client, state)))
    assert "manifest.tsr" not in z.namelist()
    assert "timestamp" in json.loads(z.read("manifest.json"))["notes"][0]


# ------------------------------------------------------------------ export, then purge
def test_purge_needs_a_closed_case_and_an_export_after_closing(client, state):
    qid = state.engine.submit(state.agent, "c1", "users", "p")["query_id"]
    state.engine.approve("C1", [qid], "admin")
    state.engine.wait("C1", qid, 5)
    form = {"csrf": client.csrf, "confirm": "C1"}
    assert client.post("/cases/C1/purge", data=form).status_code == 400  # still open
    client.post("/cases/C1/close", data={"csrf": client.csrf})
    r = client.post("/cases/C1/purge", data=form)
    assert r.status_code == 400 and "Export" in r.text
    client.get("/cases/C1/export")
    assert client.post("/cases/C1/purge", data={**form, "confirm": "wrong"}).status_code == 400
    assert client.post("/cases/C1/purge", data=form).status_code == 303
    assert state.repo.get_case("C1")["purged_at"]
    assert not any((state.settings.home / "evidence" / "C1").glob("*"))
    assert "Evidence purged" in client.get("/cases/C1").text
    actions = [r["action"] for r in state.auditor.for_case("C1").read_all()]
    assert actions[-1] == "evidence.purged"


def test_cli_verify_export(client, state, tmp_path, capsys):
    from switchboard import cli
    good = tmp_path / "good.zip"
    good.write_bytes(_export(client, state))
    assert cli.main(["verify-export", str(good)]) == 0
    assert "signature ok" in capsys.readouterr().out
    bad = tmp_path / "bad.zip"
    zin = zipfile.ZipFile(good)
    with zipfile.ZipFile(bad, "w") as zout:
        for n in zin.namelist():
            zout.writestr(n, b"{}" if n == "notes.json" else zin.read(n))
    assert cli.main(["verify-export", str(bad)]) == 2
    assert "notes.json" in capsys.readouterr().out


def test_plain_evidence_is_encrypted_at_start(store, parts):
    data = canonical_json(DOC)
    sha = sha256_hex(data)
    d = parts.settings.home / "evidence" / "C1"
    d.mkdir(parents=True)
    (d / f"{sha}.json").write_bytes(data)
    assert store.encrypt_existing() == 1
    assert [f.suffix for f in d.iterdir()] == [".enc"] and store.load("C1", sha) == DOC
    assert store.encrypt_existing() == 0


def test_first_saves_in_a_new_case_share_one_key(store, parts, monkeypatch):
    import threading
    import time as _t
    real_put = parts.secrets.put
    monkeypatch.setattr(parts.secrets, "put", lambda ref, v: (_t.sleep(0.05), real_put(ref, v))[1])
    shas = []
    threads = [threading.Thread(target=lambda i=i: shas.append(store.save("C9", {"n": i}))) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(store.load("C9", s)["n"] for s in shas) == [0, 1, 2, 3]


def test_case_ids_that_share_a_folder_on_windows_are_refused(state):
    state.repo.create_case("CaseA", "t", "auto", "admin")
    for bad in ("casea", "CASEA"):
        with pytest.raises(Exception, match="already"):
            state.repo.create_case(bad, "t", "auto", "admin")
    with pytest.raises(Exception, match="end"):
        state.repo.create_case("CaseB.", "t", "auto", "admin")


def test_purge_refused_when_another_case_shares_the_folder(client, state):
    with state.db.tx() as c:  # an older install could already hold both
        c.execute("INSERT INTO case_(id, title, approval_mode, policy_json, status, created_at) "
                  "VALUES('c1', 't', 'auto', '{}', 'open', '2026-01-01T00:00:00Z')")
    client.post("/cases/C1/close", data={"csrf": client.csrf})
    client.get("/cases/C1/export")
    r = client.post("/cases/C1/purge", data={"csrf": client.csrf, "confirm": "C1"})
    assert r.status_code == 400 and "c1" in r.text


def test_purge_needs_an_export_that_finished(client, state, monkeypatch):
    qid = state.engine.submit(state.agent, "c1", "users", "p")["query_id"]
    state.engine.approve("C1", [qid], "admin")
    state.engine.wait("C1", qid, 5)
    client.post("/cases/C1/close", data={"csrf": client.csrf})
    monkeypatch.setattr(export, "build", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        client.get("/cases/C1/export")
    r = client.post("/cases/C1/purge", data={"csrf": client.csrf, "confirm": "C1"})
    assert r.status_code == 400 and "Export" in r.text


def test_purge_refused_while_a_query_is_still_running(client, state):
    client.post("/cases/C1/close", data={"csrf": client.csrf})
    client.get("/cases/C1/export")
    with state.db.tx() as c:
        c.execute("INSERT INTO query(id, case_id, tool, query_text, purpose, status, created_at) "
                  "VALUES('Q-009999', 'C1', 'query', 'x', 'p', 'running', '2027-01-01T00:00:00Z')")
    r = client.post("/cases/C1/purge", data={"csrf": client.csrf, "confirm": "C1"})
    assert r.status_code == 400 and "running" in r.text
