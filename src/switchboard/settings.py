"""Server settings from environment variables."""

from __future__ import annotations

import ipaddress
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from .util import SwitchboardError

log = logging.getLogger("switchboard")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")


@dataclass
class Settings:
    home: Path
    bind: str
    mcp_port: int
    admin_port: int
    tls_cert: str | None
    tls_key: str | None
    allowed_hosts: tuple[str, ...] = LOOPBACK_HOSTS

    def __post_init__(self):
        self.home = Path(self.home)

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        return cls(
            home=Path(e("SWITCHBOARD_HOME", "data")),
            bind=e("SWITCHBOARD_BIND", "127.0.0.1"),
            mcp_port=int(e("SWITCHBOARD_MCP_PORT", "8765")),
            admin_port=int(e("SWITCHBOARD_ADMIN_PORT", "8766")),
            tls_cert=e("SWITCHBOARD_TLS_CERT") or None,
            tls_key=e("SWITCHBOARD_TLS_KEY") or None,
            allowed_hosts=LOOPBACK_HOSTS + tuple(h.strip() for h in e("SWITCHBOARD_ALLOWED_HOSTS", "").split(",")
                                                 if h.strip()),
        )

    @property
    def tls(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    def is_loopback(self) -> bool:
        if self.bind == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.bind).is_loopback
        except ValueError:
            return False

    def check(self) -> None:
        if not self.is_loopback() and not self.tls and os.environ.get("SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER") == "1":
            log.warning("Serving plaintext HTTP on %s because SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER=1. Publish the "
                        "ports on 127.0.0.1 only, or put TLS in front.", self.bind)
            return
        if not self.is_loopback() and not self.tls:
            raise SwitchboardError(
                f"Refusing to bind {self.bind} without TLS: set SWITCHBOARD_TLS_CERT and SWITCHBOARD_TLS_KEY.")
