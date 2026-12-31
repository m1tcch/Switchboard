"""Secret storage in the OS credential vault (Windows Credential Manager via `keyring`).

Secrets (API keys, access tokens, Kibana session cookies, the audit HMAC key) are never written to
the harness data folder and are never returned to the agent.
"""

from __future__ import annotations

import json
from typing import Any

import keyring

SERVICE = "ElasticHarness"


def _get(user: str) -> str | None:
    return keyring.get_password(SERVICE, user)


def _set(user: str, value: str) -> None:
    keyring.set_password(SERVICE, user, value)


def _delete(user: str) -> None:
    try:
        keyring.delete_password(SERVICE, user)
    except keyring.errors.PasswordDeleteError:
        pass


def get_credentials(profile: str) -> dict[str, Any] | None:
    raw = _get(f"profile:{profile}")
    return json.loads(raw) if raw else None


def set_credentials(profile: str, creds: dict[str, Any]) -> None:
    _set(f"profile:{profile}", json.dumps(creds, separators=(",", ":")))


def delete_credentials(profile: str) -> None:
    _delete(f"profile:{profile}")


def get_audit_key(case: str) -> bytes | None:
    raw = _get(f"auditkey:{case}")
    return bytes.fromhex(raw) if raw else None


def set_audit_key(case: str, key: bytes) -> None:
    _set(f"auditkey:{case}", key.hex())
