import os
import sqlite3

import pytest

from switchboard import secretstore
from switchboard.secretstore import SecretStore, load_master_key
from switchboard.util import SwitchboardError


@pytest.fixture
def conn(tmp_path):
    return sqlite3.connect(tmp_path / "s.db")


KEY = b"k" * 32


def test_roundtrip(conn):
    s = SecretStore(conn, KEY)
    s.put("cred:1", {"api_key": "S3CRET"})
    assert s.get("cred:1") == {"api_key": "S3CRET"}
    assert s.exists("cred:1")
    s.delete("cred:1")
    assert s.get("cred:1") is None


def test_wrong_key_fails(conn):
    SecretStore(conn, KEY).put("cred:1", {"a": "b"})
    with pytest.raises(SwitchboardError):
        SecretStore(conn, b"x" * 32).get("cred:1")


def test_ref_is_bound(conn):
    s = SecretStore(conn, KEY)
    s.put("cred:1", {"a": "b"})
    conn.execute("INSERT INTO secret(ref, nonce, blob, updated_at) "
                 "SELECT 'cred:2', nonce, blob, updated_at FROM secret WHERE ref='cred:1'")
    with pytest.raises(SwitchboardError):
        s.get("cred:2")


def test_blob_not_plaintext(conn, tmp_path):
    SecretStore(conn, KEY).put("cred:1", {"api_key": "S3CRET"})
    conn.commit()
    assert b"S3CRET" not in (tmp_path / "s.db").read_bytes()


def test_master_key_env(home, monkeypatch):
    import base64
    monkeypatch.setenv("SWITCHBOARD_MASTER_KEY", base64.urlsafe_b64encode(KEY).decode())
    monkeypatch.setattr(secretstore, "_keyring_get", lambda: "should-not-be-used")
    assert load_master_key(home) == KEY


def test_master_key_file(home, monkeypatch, tmp_path):
    import base64
    f = tmp_path / "mk"
    f.write_text(base64.urlsafe_b64encode(KEY).decode() + "\n")
    monkeypatch.delenv("SWITCHBOARD_MASTER_KEY", raising=False)
    monkeypatch.setenv("SWITCHBOARD_MASTER_KEY_FILE", str(f))
    assert load_master_key(home) == KEY


def test_no_master_key(home, monkeypatch):
    monkeypatch.delenv("SWITCHBOARD_MASTER_KEY", raising=False)
    monkeypatch.delenv("SWITCHBOARD_MASTER_KEY_FILE", raising=False)
    monkeypatch.setattr(secretstore, "_keyring_get", lambda: None)
    with pytest.raises(SwitchboardError, match="SWITCHBOARD_MASTER_KEY"):
        load_master_key(home)
