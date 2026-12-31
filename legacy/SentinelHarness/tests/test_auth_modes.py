"""No-app-registration auth: shared first-party client and azure_cli mode."""

import pytest

from sentinel_harness import auth
from sentinel_harness.auth import (
    AZURE_CLI_PUBLIC_CLIENT,
    AuthError,
    check_token_policy,
    effective_client_id,
    scopes_for,
)
from sentinel_harness.config import Tenant, Workspace, load_config

TID = "11111111-1111-1111-1111-111111111111"


def _t(**kw):
    return Tenant("t", TID, workspaces={"m": Workspace("m", "w")}, **kw)


def test_dedicated_detection():
    assert _t(client_id="app", auth_mode="browser").uses_dedicated_app
    assert not _t(auth_mode="browser").uses_dedicated_app              # no client_id
    assert not _t(client_id="app", auth_mode="azure_cli").uses_dedicated_app
    assert not _t(auth_mode="azure_cli").uses_dedicated_app


def test_client_id_fallback_to_first_party():
    assert effective_client_id(_t()) == AZURE_CLI_PUBLIC_CLIENT
    assert effective_client_id(_t(client_id="myapp")) == "myapp"


def test_scopes_minimal_for_dedicated_default_for_shared():
    assert scopes_for(auth.GRAPH, dedicated=True) == [
        f"{auth.GRAPH}/ThreatHunting.Read.All",
        f"{auth.GRAPH}/SecurityIncident.Read.All",
        f"{auth.GRAPH}/SecurityAlert.Read.All",
    ]
    assert scopes_for(auth.GRAPH, dedicated=False) == [f"{auth.GRAPH}/.default"]


def test_shared_client_broad_scopes_warn_not_refused():
    """A first-party/az token carries broad delegated scopes. In non-strict
    (shared) mode that is a logged warning, not a refusal; forbidden scopes and
    tenant mismatch are still hard failures."""
    t = _t()  # shared client -> strict not meaningful
    broad = {"tid": TID, "scp": "AuditLog.Read.All Directory.Read.All User.Read Mail.ReadWrite"}
    warnings = check_token_policy(auth.GRAPH, broad, t, strict=False)
    assert warnings and "beyond the read-only set" in warnings[0]

    # still refuse the explicitly forbidden scope even in shared mode
    with pytest.raises(AuthError):
        check_token_policy(auth.GRAPH, {"tid": TID, "scp": "SentinelPlatform.DelegatedAccess"},
                           t, strict=False)
    # still refuse a wrong tenant and app-only tokens
    with pytest.raises(AuthError):
        check_token_policy(auth.GRAPH, {"tid": "other", "scp": "User.Read"}, t, strict=False)
    with pytest.raises(AuthError):
        check_token_policy(auth.GRAPH, {"tid": TID, "roles": ["x"]}, t, strict=False)


def test_dedicated_app_still_strict():
    t = _t(client_id="app", auth_mode="browser")
    with pytest.raises(AuthError):
        check_token_policy(auth.GRAPH, {"tid": TID, "scp": "SecurityIncident.ReadWrite.All"},
                           t, strict=True)


def test_config_without_client_id_loads(tmp_path, monkeypatch):
    (tmp_path / "config.toml").write_text(
        f"""
[tenants.guest]
tenant_id = "{TID}"
auth_mode = "azure_cli"
[tenants.guest.workspaces.main]
workspace_id = "22222222-2222-2222-2222-222222222222"
subscription_id = "33333333-3333-3333-3333-333333333333"
resource_group = "rg"
workspace_name = "law"
""", encoding="utf-8")
    monkeypatch.setenv("SENTINEL_HARNESS_HOME", str(tmp_path))
    cfg = load_config()
    t = cfg.tenant("guest")
    assert t.client_id == "" and t.auth_mode == "azure_cli"
    assert not t.uses_dedicated_app
    assert effective_client_id(t) == AZURE_CLI_PUBLIC_CLIENT


def test_token_provider_relaxes_strict_for_shared(tmp_path):
    from sentinel_harness.auth import TokenProvider
    tp = TokenProvider(tmp_path, _t(), strict_scopes=True)
    assert tp.strict is False and tp.dedicated is False
    tp2 = TokenProvider(tmp_path, _t(client_id="app", auth_mode="browser"), strict_scopes=True)
    assert tp2.strict is True
