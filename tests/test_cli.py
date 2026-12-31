import base64
import json

import pytest

from switchboard import cli
from switchboard.app_state import AppState
from switchboard.settings import Settings
from switchboard.util import SwitchboardError
from switchboard.web import auth as webauth

PW = "correct horse battery staple"


@pytest.fixture
def env(tmp_path, monkeypatch):
    keyfile = tmp_path / "master.key"
    monkeypatch.setenv("SWITCHBOARD_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SWITCHBOARD_MASTER_KEY", raising=False)
    monkeypatch.setenv("SWITCHBOARD_MASTER_KEY_FILE", str(keyfile))
    monkeypatch.delenv("SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER", raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": PW)
    return tmp_path, keyfile


def test_init_creates_home_and_admin(env, capsys):
    tmp, keyfile = env
    assert cli.main(["init", "--key-file", str(keyfile)]) == 0
    assert len(base64.urlsafe_b64decode(keyfile.read_text().strip())) == 32
    st = AppState.open(Settings.from_env())
    assert webauth.check_admin_password(st, PW)
    assert cli.main(["init", "--key-file", str(keyfile)]) == 0  # idempotent: key kept
    assert AppState.open(Settings.from_env()).secrets  # same key still opens the store
    assert "already exists" in capsys.readouterr().out


def test_init_password_mismatch(env, monkeypatch):
    tmp, keyfile = env
    answers = iter([PW, PW + "x"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["init", "--key-file", str(keyfile)]) == 1


def test_create_agent_key_prints_once(env, capsys):
    tmp, keyfile = env
    cli.main(["init", "--key-file", str(keyfile)])
    st = AppState.open(Settings.from_env())
    st.repo.create_case("C1", "t", "auto", "admin")
    capsys.readouterr()
    assert cli.main(["create-agent-key", "--case", "C1", "--label", "laptop"]) == 0
    key = capsys.readouterr().out.strip().splitlines()[0]
    assert AppState.open(Settings.from_env()).repo.resolve_agent_key(key)["case_id"] == "C1"


def test_verify_reports_tamper(env, capsys):
    tmp, keyfile = env
    cli.main(["init", "--key-file", str(keyfile)])
    st = AppState.open(Settings.from_env())
    st.repo.create_case("C1", "t", "auto", "admin")
    st.repo.add_note("C1", "hello", None, "admin")
    capsys.readouterr()
    assert cli.main(["verify"]) == 0
    assert "C1: ok" in capsys.readouterr().out
    log = st.auditor.for_case("C1").path
    lines = log.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[-1])
    rec["details"]["text"] = "edited"
    lines[-1] = json.dumps(rec, sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert cli.main(["verify", "--case", "C1"]) == 2
    assert "C1: TAMPERED" in capsys.readouterr().out


def test_serve_refuses_non_loopback_without_tls(env, monkeypatch):
    monkeypatch.setenv("SWITCHBOARD_BIND", "0.0.0.0")
    with pytest.raises(SwitchboardError, match="TLS"):
        Settings.from_env().check()
    assert cli.main(["serve", "--check-only"]) == 1


def test_plaintext_container_flag_allows_bind(env, monkeypatch, caplog):
    monkeypatch.setenv("SWITCHBOARD_BIND", "0.0.0.0")
    monkeypatch.setenv("SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER", "1")
    Settings.from_env().check()
    assert "plaintext" in caplog.text.lower()


def test_allowed_hosts_include_loopback_and_configured(monkeypatch):
    monkeypatch.setenv("SWITCHBOARD_ALLOWED_HOSTS", "switchboard.ir.local, 10.0.0.5")
    s = Settings.from_env()
    assert {"127.0.0.1", "localhost", "switchboard.ir.local", "10.0.0.5"} <= set(s.allowed_hosts)
