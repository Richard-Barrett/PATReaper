"""GitHub App onboarding contracts: mock GET-only identity and installation probes."""
import json
import sys

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from patreaper.app_readiness import check_app, permission_plan
from patreaper.cli import main
from patreaper.config import Settings


def config(tmp_path, *, token_types=("classic",), key=True):
    private = tmp_path / "app.pem"
    if key:
        obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private.write_bytes(obj.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        private.chmod(0o600)
    return Settings.model_validate({"environment": "test", "enterprise": "example", "mode": "cloud_saml",
        "app_id": "42", "app_key_file": str(private), "organizations": [
          {"slug": "example-org", "installation_id": 1001}],
        "token_types": token_types})


def test_permissions_least_privilege():
    assert permission_plan()["permissions"] == {"organization_administration": "read"}
    assert permission_plan(("classic",), True)["permissions"] == {"organization_administration": "write"}
    assert permission_plan(("classic", "fine_grained"))["permissions"]["organization_personal_access_tokens"] == "read"
    assert permission_plan(("fine_grained",), True)["permissions"] == {"organization_personal_access_tokens": "write"}
    with pytest.raises(ValueError, match="unsupported_token_type"):
        permission_plan(("ghes",))


def test_missing_key_blocks_live_and_does_not_request_network(tmp_path):
    s = config(tmp_path, key=False)
    result = check_app(s, live=True)
    assert not result["ready"]
    assert "github_app_private_key_unavailable_or_invalid" in result["errors"]
    assert result["network_probe"] == "blocked_by_local_preflight"
    assert result["github_mutations"] == 0


def test_local_valid_key_is_not_live_proof(tmp_path):
    r = check_app(config(tmp_path))
    assert r["ready"] and not r["live_verified"]
    assert r["organizations_checked"] == 0
    assert r["installation_tokens_requested"] == 0


def test_read_only_live_installation_and_missing_permission(tmp_path):
    requests = []
    def transport(request):
        requests.append(request)
        assert request.method == "GET"
        assert request.headers.get("authorization", "").startswith("Bearer ")
        if request.url.path == "/app":
            return httpx.Response(200, json={"id": 42, "permissions": {
                "organization_administration": "read", "organization_personal_access_tokens": "read"}})
        if request.url.path == "/app/installations/1001":
            return httpx.Response(200, json={"id": 1001, "account": {"login": "example-org"},
                "permissions": {"organization_administration": "read", "organization_personal_access_tokens": "read"}})
        raise AssertionError("unexpected route")
    client = httpx.Client(transport=httpx.MockTransport(transport))
    settings = config(tmp_path, token_types=("classic", "fine_grained"))
    result = check_app(settings, live=True, client=client)
    assert result["ready"] and result["live_verified"] and result["organizations_checked"] == 1
    assert [r.url.path for r in requests] == ["/app", "/app/installations/1001"]
    assert result["github_mutations"] == 0 and result["installation_tokens_requested"] == 0
    client = httpx.Client(transport=httpx.MockTransport(transport))
    result = check_app(settings, live=True, expect_enforcement=True, client=client)
    assert not result["ready"] and "app_permission_missing_organization_administration" in result["errors"]
    assert not result["live_verified"]


def test_wrong_identity_and_org_fail_closed(tmp_path):
    s = config(tmp_path)
    for response in ({"id": 43, "permissions": {"organization_administration": "write"}},
                     {"id": "bad", "permissions": {}}):
        client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=response)))
        assert "github_app_identity_mismatch" in check_app(s, live=True, client=client)["errors"]
    def transport(request):
        return httpx.Response(200, json=({"id": 42, "permissions": {"organization_administration": "write"}}
            if request.url.path == "/app" else
            {"id": 1001, "account": {"login": "wrong-org"},
             "permissions": {"organization_administration": "write"}}))
    r = check_app(s, live=True, client=httpx.Client(transport=httpx.MockTransport(transport)))
    assert "installation_not_active_or_wrong_organization:example-org" in r["errors"]


def test_app_permissions_cli_does_not_load_config(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["patreaper", "app-permissions", "--token-types", "both"])
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["permissions"]["organization_personal_access_tokens"] == "read"


def test_app_check_cli_reports_missing_key(tmp_path, monkeypatch, capsys):
    s = config(tmp_path, key=False)
    f = tmp_path / "settings.json"
    f.write_text(s.model_dump_json())
    monkeypatch.setattr(sys, "argv", ["patreaper", "--config", str(f), "app-check"])
    assert main() == 2
    result = json.loads(capsys.readouterr().out)
    assert not result["ready"] and result["github_mutations"] == 0
