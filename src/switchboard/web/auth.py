"""Single local admin: scrypt password, in-memory sessions, CSRF tokens, login rate limit."""

from __future__ import annotations

import hashlib
import hmac
import secrets as pysecrets
import threading
import time
from collections import deque

from ..util import SwitchboardError, utcnow

MIN_PASSWORD = 12
SESSION_SECONDS = 12 * 3600
MAX_FAILURES_PER_MIN = 5
COOKIE = "sb_admin"
PRE_COOKIE = "sb_pre"


def _hash(pw: str, salt: bytes) -> str:
    return hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def set_admin_password(state, password: str) -> None:
    if len(password or "") < MIN_PASSWORD:
        raise SwitchboardError(f"Admin password must be at least {MIN_PASSWORD} characters.")
    salt = pysecrets.token_bytes(16)
    with state.db.tx() as c:
        c.execute("INSERT INTO admin(id, password_hash, salt, created_at) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE "
                  "SET password_hash=excluded.password_hash, salt=excluded.salt", (_hash(password, salt), salt.hex(),
                                                                                   utcnow()))
    state.repo.audit(None, "admin.password_set", "admin", {})


def admin_exists(state) -> bool:
    return state.db.conn.execute("SELECT 1 FROM admin WHERE id=1").fetchone() is not None


def check_admin_password(state, password: str) -> bool:
    r = state.db.conn.execute("SELECT password_hash, salt FROM admin WHERE id=1").fetchone()
    if r is None:
        return False
    return hmac.compare_digest(r[0], _hash(password or "", bytes.fromhex(r[1])))


class Sessions:
    def __init__(self):
        self._s: dict[str, dict] = {}
        self._fail: deque[float] = deque()
        self._lock = threading.Lock()

    def create(self) -> tuple[str, str]:
        token, csrf = pysecrets.token_urlsafe(32), pysecrets.token_urlsafe(32)
        with self._lock:
            self._s[token] = {"exp": time.time() + SESSION_SECONDS, "csrf": csrf}
        return token, csrf

    def get(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self._lock:
            s = self._s.get(token)
            if s and s["exp"] < time.time():
                self._s.pop(token, None)
                return None
            return s

    def drop(self, token: str | None) -> None:
        with self._lock:
            self._s.pop(token or "", None)

    def limited(self) -> bool:
        with self._lock:
            now = time.time()
            while self._fail and now - self._fail[0] > 60:
                self._fail.popleft()
            return len(self._fail) >= MAX_FAILURES_PER_MIN

    def failed(self) -> None:
        with self._lock:
            self._fail.append(time.time())
