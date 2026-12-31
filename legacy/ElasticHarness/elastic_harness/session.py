"""Open the active case + an authenticated client from the vault."""

from __future__ import annotations

from typing import Any

import httpx

from . import secrets as vault
from .case import Case
from .client import ElasticClient
from .config import HarnessError, Profile, get_active, get_profile

# Tests may inject an httpx transport here.
TRANSPORT: httpx.BaseTransport | None = None


def active_case() -> Case:
    name = get_active().get("case")
    if not name:
        raise HarnessError("No active case. A human must run: eh init-case <name>  (or eh use-case <name>)")
    return Case(name)


def client_for(profile: Profile | None = None) -> ElasticClient:
    profile = profile or get_profile()
    creds = vault.get_credentials(profile.name)

    def persist(new: dict[str, Any]) -> None:
        vault.set_credentials(profile.name, new)

    return ElasticClient(profile, creds, on_creds_update=persist, transport=TRANSPORT)
