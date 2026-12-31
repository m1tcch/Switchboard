import pytest

from switchboard.settings import Settings
from switchboard.util import SwitchboardError


def _s(bind, cert=None, key=None):
    return Settings(home=".", bind=bind, mcp_port=8765, admin_port=8766, tls_cert=cert, tls_key=key)


def test_non_loopback_without_tls_refused():
    with pytest.raises(SwitchboardError):
        _s("0.0.0.0").check()


def test_non_loopback_with_tls_ok():
    _s("0.0.0.0", "c.pem", "k.pem").check()


def test_loopback_ok():
    _s("127.0.0.1").check()
    _s("::1").check()
    _s("localhost").check()


def test_defaults(monkeypatch):
    for k in ("SWITCHBOARD_HOME", "SWITCHBOARD_BIND", "SWITCHBOARD_MCP_PORT", "SWITCHBOARD_ADMIN_PORT"):
        monkeypatch.delenv(k, raising=False)
    s = Settings.from_env()
    assert (s.bind, s.mcp_port, s.admin_port) == ("127.0.0.1", 8765, 8766)
