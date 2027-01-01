"""Everything one Switchboard process shares, wired once."""

from __future__ import annotations

from dataclasses import dataclass

from .audit import Auditor
from .cases import Repo
from .db import Database
from .engine import Engine
from .evidence import EvidenceStore
from .gateway import Gateway
from .secretstore import SecretStore, load_master_key
from .settings import Settings


@dataclass
class AppState:
    settings: Settings
    db: Database
    secrets: SecretStore
    auditor: Auditor
    evidence: EvidenceStore
    repo: Repo
    gateway: Gateway
    engine: Engine

    @classmethod
    def open(cls, settings: Settings, master_key: bytes | None = None, transport=None,
             wait_seconds: float = 20.0) -> "AppState":
        settings.home.mkdir(parents=True, exist_ok=True)
        db = Database(settings.home / "switchboard.db")
        secrets = SecretStore(db.conn, master_key or load_master_key(settings), db.lock)
        auditor = Auditor(settings.home, secrets)
        evidence = EvidenceStore(settings.home / "evidence", secrets)
        evidence.encrypt_existing()
        repo = Repo(db, secrets, auditor, evidence)
        gateway = Gateway(repo, transport)
        engine = Engine(repo, gateway, evidence, wait_seconds=wait_seconds)
        return cls(settings, db, secrets, auditor, evidence, repo, gateway, engine)
