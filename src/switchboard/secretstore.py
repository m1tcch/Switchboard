"""Encrypted secret store (AES-256-GCM) inside the SQLite DB.

The master key lives outside the data directory: env var, a Docker secret file, or the OS keyring.
Secrets are write-only from every API: callers outside the gateway never get them back.
"""

from __future__ import annotations

import base64
import json
import os
import secrets as pysecrets
import sqlite3
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .settings import Settings
from .util import SwitchboardError, utcnow

KEYRING_SERVICE = "Switchboard"
KEYRING_USER = "master_key"

TABLE = ("CREATE TABLE IF NOT EXISTS secret(ref TEXT PRIMARY KEY, nonce BLOB NOT NULL, "
         "blob BLOB NOT NULL, updated_at TEXT NOT NULL)")


def _keyring_get() -> str | None:
    try:
        import keyring
        return keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception:  # no usable backend (e.g. container)
        return None


def _decode(raw: str, source: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(raw.strip())
    except Exception:
        raise SwitchboardError(f"Master key from {source} is not valid base64.") from None
    if len(key) != 32:
        raise SwitchboardError(f"Master key from {source} must decode to 32 bytes.")
    return key


def load_master_key(settings: Settings) -> bytes:
    if os.environ.get("SWITCHBOARD_MASTER_KEY"):
        return _decode(os.environ["SWITCHBOARD_MASTER_KEY"], "SWITCHBOARD_MASTER_KEY")
    path = os.environ.get("SWITCHBOARD_MASTER_KEY_FILE")
    if path:
        with open(path, encoding="utf-8") as fh:
            return _decode(fh.read(), "SWITCHBOARD_MASTER_KEY_FILE")
    raw = _keyring_get()
    if raw:
        return _decode(raw, "OS keyring")
    raise SwitchboardError(
        "No master key: set SWITCHBOARD_MASTER_KEY or SWITCHBOARD_MASTER_KEY_FILE, "
        "or run `switchboard init` to create one in the OS keyring.")


def init_master_key(settings: Settings) -> str:
    """Create a master key in the OS keyring if none is configured. Returns where the key is."""
    try:
        load_master_key(settings)
        return "existing"
    except SwitchboardError:
        pass
    import keyring
    keyring.set_password(KEYRING_SERVICE, KEYRING_USER,
                         base64.urlsafe_b64encode(pysecrets.token_bytes(32)).decode())
    return "OS keyring"


class SecretStore:
    def __init__(self, conn: sqlite3.Connection, key: bytes, lock: threading.RLock | None = None):
        self._conn = conn
        self._aead = AESGCM(key)
        self._lock = lock or threading.RLock()
        with self._lock:
            conn.execute(TABLE)
            row = conn.execute("SELECT ref FROM secret LIMIT 1").fetchone()
        if row is not None:  # fail at start, not later on every sign-in, if the key was swapped
            try:
                self.get(row[0])
            except SwitchboardError:
                raise SwitchboardError(
                    "The master key does not match this data folder: its stored sign-ins and audit keys were "
                    "encrypted with another key. Start with the original key (SWITCHBOARD_MASTER_KEY_FILE, "
                    "SWITCHBOARD_MASTER_KEY or the OS keyring); never create a new one for an existing folder.") from None

    def _write(self, sql: str, args: tuple) -> None:
        with self._lock:
            started = not self._conn.in_transaction  # don't commit a caller's open transaction
            self._conn.execute(sql, args)
            if started and self._conn.in_transaction:
                self._conn.commit()

    def put(self, ref: str, value: dict) -> None:
        nonce = os.urandom(12)
        blob = self._aead.encrypt(nonce, json.dumps(value).encode("utf-8"), ref.encode("utf-8"))
        self._write(
            "INSERT INTO secret(ref, nonce, blob, updated_at) VALUES(?,?,?,?) "
            "ON CONFLICT(ref) DO UPDATE SET nonce=excluded.nonce, blob=excluded.blob, "
            "updated_at=excluded.updated_at", (ref, nonce, blob, utcnow()))

    def get(self, ref: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT nonce, blob FROM secret WHERE ref=?", (ref,)).fetchone()
        if row is None:
            return None
        try:
            plain = self._aead.decrypt(row[0], row[1], ref.encode("utf-8"))
        except InvalidTag:
            raise SwitchboardError(f"Secret {ref!r} cannot be decrypted (wrong master key or tampered).") from None
        return json.loads(plain)

    def exists(self, ref: str) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM secret WHERE ref=?", (ref,)).fetchone() is not None

    def delete(self, ref: str) -> None:
        self._write("DELETE FROM secret WHERE ref=?", (ref,))
