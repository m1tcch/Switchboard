import pytest

from switchboard.settings import Settings


@pytest.fixture
def home(tmp_path):
    return Settings(home=tmp_path, bind="127.0.0.1", mcp_port=8765, admin_port=8766,
                    tls_cert=None, tls_key=None)


@pytest.fixture
def parts(home):
    """db, secrets, auditor, evidence, repo wired together."""
    from types import SimpleNamespace

    from switchboard.audit import Auditor
    from switchboard.cases import Repo
    from switchboard.db import Database
    from switchboard.evidence import EvidenceStore
    from switchboard.secretstore import SecretStore

    db = Database(home.home / "switchboard.db")
    secrets = SecretStore(db.conn, b"m" * 32, db.lock)
    auditor = Auditor(home.home, secrets)
    evidence = EvidenceStore(home.home / "evidence", secrets)
    repo = Repo(db, secrets, auditor, evidence)
    return SimpleNamespace(db=db, secrets=secrets, auditor=auditor, evidence=evidence, repo=repo,
                           settings=home)


@pytest.fixture
def repo(parts, monkeypatch):
    from fakes import register_stub
    register_stub(monkeypatch)
    return parts.repo
