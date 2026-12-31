"""Test doubles shared across the suite."""

from switchboard import connectors


class StubConnector:
    platform = "stub"
    auth_methods = ("api_key",)

    def validate_config(self, config):
        if "url" not in config:
            from switchboard.util import SwitchboardError
            raise SwitchboardError("url required")
        return config


def register_stub(monkeypatch, conn=None):
    c = conn or StubConnector()
    monkeypatch.setitem(connectors.REGISTRY, c.platform, c)
    return c
