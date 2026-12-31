"""Server settings from environment variables."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from .util import SwitchboardError


@dataclass
class Settings:
    home: Path
    bind: str
    mcp_port: int
    admin_port: int
    tls_cert: str | None
    tls_key: str | None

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
        if not self.is_loopback() and not self.tls:
            raise SwitchboardError(
                f"Refusing to bind {self.bind} without TLS: set SWITCHBOARD_TLS_CERT and SWITCHBOARD_TLS_KEY.")
