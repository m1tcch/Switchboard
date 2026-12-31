import pytest

from switchboard.settings import Settings


@pytest.fixture
def home(tmp_path):
    return Settings(home=tmp_path, bind="127.0.0.1", mcp_port=8765, admin_port=8766,
                    tls_cert=None, tls_key=None)
