"""Shared helpers and error types. Error messages are safe to show the agent (never contain secrets)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


class SwitchboardError(Exception):
    pass


class NotFound(SwitchboardError):
    pass


class AuthRequired(SwitchboardError):
    pass


class Refused(SwitchboardError):
    def __init__(self, check: str, reason: str):
        super().__init__(f"refused by {check}: {reason}")
        self.check = check
        self.reason = reason


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now() -> datetime:
    return datetime.now(timezone.utc)


def utcnow() -> str:
    return now().isoformat(timespec="milliseconds").replace("+00:00", "Z")
