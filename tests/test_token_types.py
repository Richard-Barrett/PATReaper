"""Opt-in fine-grained PAT contracts, including identity and mutation safety."""
from copy import deepcopy
from datetime import timedelta
import json

import httpx
import pytest
from pydantic import ValidationError

from cpatreaper.config import Settings
from cpatreaper.domain import Policy, SafetyError, evaluate, now
from cpatreaper.engine import baseline_plan, submit_baseline
from cpatreaper.github import GitHubProvider


def test_classic_is_the_default_and_preserves_legacy_target(cloud_settings):
    assert cloud_settings.token_types == ("classic",)
    assert cloud_settings.is_protected(17, "fine_grained") is False
    assert cloud_settings.target() != cloud_settings.model_copy(update={"token_types": ("classic", "fine_grained")}).target()
    assert cloud_settings.safety_binding() != cloud_settings.model_copy(update={"token_types": ("classic", "fine_grained")}).safety_binding()


@pytest.mark.parametrize("types", [[], ["classic", "classic"], ["ssh"], ["fine_grained", "fine_grained"]])
def test_unsafe_token_type_configuration_rejected(cloud_settings, types):
    with pytest.raises(ValidationError):
        Settings.model_validate({**cloud_settings.model_dump(), "token_types": types})


def test_ghes_fine_grained_requires_explicit_new_adapter():
    with pytest.raises(ValidationError, match="fine_grained_inventory_not_supported"):
        Settings(environment="ghes", enterprise="ghes", mode="ghes",
                 api_base="https://github.example/api/v3", ghes_admin_token_file="/run/secret",
                 ghes_admin_token_id=99, token_types=("classic", "fine_grained"))


def fine_grained_row(selection="all", permissions=None):
    return {"id": 25381, "token_id": 98716, "owner": {"id": 100, "login": "alice"},
            "repository_selection": selection,
            "permissions": permissions if permissions is not None else {
                "organization": {"members": "read"}, "repository": {"metadata": "read"}},
            "token_expires_at": (now() + timedelta(hours=3)).isoformat(),
            "token_name": "Not stored", "token_last_used_at": None}


def provider_for_test(cloud_settings, token_types, rows, repos=()):
    calls = []

    def handler(request):
        calls.append(request)
        headers = {"x-ratelimit-remaining": "10000", "x-github-request-id": "SYNTHETIC"}
        path = request.url.path
        if path.endswith("/credential-authorizations"):
            return httpx.Response(200, json=[], headers=headers)
        if path.endswith("/repositories"):
            return httpx.Response(200, json=list(repos), headers=headers)
        if request.method == "POST":
            return httpx.Response(204, headers=headers)
        if path.endswith("/personal-access-tokens"):
            return httpx.Response(200, json=rows, headers=headers)
        raise AssertionError(f"Unexpected request to {path}")

    settings = cloud_settings.model_copy(update={"token_types": token_types})
    provider = GitHubProvider(settings, httpx.Client(transport=httpx.MockTransport(handler)))
    provider.tokens[1234] = ("synthetic-installation", now() + timedelta(hours=1))
    return provider, calls


def test_opt_in_fine_grained_inventory_and_per_token_revocation(cloud_settings):
    provider, calls = provider_for_test(cloud_settings, ("classic", "fine_grained"), [fine_grained_row()])
    try:
        [credential] = provider.inventory()
        assert credential.token_type == "fine_grained"
        assert (credential.credential_id, credential.token_id) == (25381, 98716)
        assert credential.effect == "remove_organization_fine_grained"
        assert credential.scopes == ("org:members:read", "repo:metadata:read", "repo_selection:all")
        assert "Not stored" not in credential.model_dump_json()
        assert provider.revoke(credential) == "SYNTHETIC"
        assert calls[-1].method == "POST"
        assert calls[-1].url.path.endswith("/personal-access-tokens/25381")
        assert json.loads(calls[-1].content) == {"action": "revoke"}
        assert not any(call.method == "DELETE" for call in calls)
    finally:
        provider.close()


def test_fine_grained_only_does_not_scan_classic_authorizations(cloud_settings):
    provider, calls = provider_for_test(cloud_settings, ("fine_grained",), [fine_grained_row()])
    try:
        assert len(provider.inventory()) == 1
        assert not any("credential-authorizations" in call.url.path for call in calls)
    finally:
        provider.close()


def test_selected_repositories_are_bound_to_immutable_ids(cloud_settings):
    provider, calls = provider_for_test(cloud_settings, ("fine_grained",),
                                        [fine_grained_row("selected")], repos=[{"id": 83}, {"id": 17}])
    try:
        [credential] = provider.inventory()
        assert "repo_id:17" in credential.scopes and "repo_id:83" in credential.scopes
        assert "repo_selection:selected" in credential.scopes
        assert any(call.url.path.endswith("/25381/repositories") for call in calls)
    finally:
        provider.close()


def test_unknown_repository_selection_or_identity_stops_inventory(cloud_settings):
    for row in (fine_grained_row("unknown"), {**fine_grained_row(), "owner": {"login": "alice"}}):
        provider, _ = provider_for_test(cloud_settings, ("fine_grained",), [row])
        try:
            with pytest.raises(SafetyError):
                provider.inventory()
        finally:
            provider.close()


def test_missing_fine_grained_permissions_are_not_silently_approved(lab):
    policy = deepcopy(lab.policy)
    policy["exceptions"][0]["token_type"] = "fine_grained"
    credential = lab.provider.credentials[0].model_copy(update={
        "token_type": "fine_grained", "effect": "remove_organization_fine_grained", "scopes": None})
    assert evaluate(credential, Policy.model_validate(policy), now(), [credential]).action == "hold"


def test_exception_grants_are_type_specific_even_for_matching_ids(lab):
    classic = lab.provider.credentials[0]
    fg = classic.model_copy(update={"token_type": "fine_grained", "effect": "remove_organization_fine_grained"})
    assert classic.identity() != fg.identity()
    original = Policy.model_validate(lab.policy)
    assert evaluate(classic, original, now(), [classic, fg]).action == "keep"
    assert evaluate(fg, original, now(), [classic, fg]).action == "revoke"
    document = deepcopy(lab.policy)
    document["exceptions"][0]["token_type"] = "fine_grained"
    modified = Policy.model_validate(document)
    assert evaluate(classic, modified, now(), [classic, fg]).action == "revoke"
    assert evaluate(fg, modified, now(), [classic, fg]).action == "keep"


def test_protection_is_type_specific(cloud_settings):
    settings = cloud_settings.model_copy(update={"protected_token_ids": (42,),
                                         "protected_fine_grained_token_ids": (84,)})
    assert settings.is_protected(42, "classic")
    assert not settings.is_protected(42, "fine_grained")
    assert settings.is_protected(84, "fine_grained")
    assert not settings.is_protected(84, "classic")


def test_fine_grained_is_never_silently_revoked_via_classic_effect(cloud_settings):
    provider, calls = provider_for_test(cloud_settings, ("fine_grained",), [fine_grained_row()])
    try:
        credential = provider.inventory()[0]
        with pytest.raises(SafetyError, match="effect_mismatch"):
            provider.revoke(credential.model_copy(update={"effect": "remove_organization_sso"}))
        assert not any(call.method in {"POST", "DELETE"} for call in calls)
    finally:
        provider.close()


def test_baseline_is_intentionally_classic_only(lab):
    lab.update_settings(token_types=("classic", "fine_grained"))
    with pytest.raises(SafetyError, match="baseline_requires_classic_only"):
        baseline_plan(lab.settings, lab.store, lab.provider, "operator", "TICKET", "evidence")
    with pytest.raises(SafetyError, match="baseline_requires_classic_only"):
        submit_baseline(lab.settings, lab.store, {}, [], "demo")


def test_fine_grained_finding_is_type_aware_and_old_findings_default_classic(lab):
    from sqlalchemy import insert, select
    from cpatreaper import schema
    from cpatreaper.api import Finding
    from cpatreaper.engine import scan

    same_id = lab.provider.credentials[0].model_copy(update={
        "token_type": "fine_grained", "effect": "remove_organization_fine_grained"})
    # Fine-grained approval must be explicitly signed; classic grant is not inherited.
    updated = deepcopy(lab.policy)
    updated["version"] = 2
    updated["exceptions"].append({**updated["exceptions"][0], "id": "fg-approved",
                                  "token_type": "fine_grained"})
    lab.store.import_policy(updated, lab.signatures(updated))
    lab.provider.credentials = [lab.provider.credentials[0], same_id]
    finding = Finding(id="fg-compromise", source="test", target=lab.settings.target(),
                      owner_id=100, token_id=1001, token_type="fine_grained",
                      classification="confirmed_compromise")
    assert finding.token_type == "fine_grained"
    assert Finding.model_validate({**finding.model_dump(), "token_type": "classic"}).token_type == "classic"
    with lab.store.transaction() as tx:
        tx.execute(insert(schema.findings).values(id=finding.id, source=finding.source,
            target=finding.target, owner_id=finding.owner_id, token_id=finding.token_id,
            token_type=finding.token_type, received_at=now().isoformat()))
    report = scan(lab.settings, lab.store, lab.provider)
    assert report["candidate_count"] == 1
    with lab.store.engine.connect() as tx:
        records = tx.execute(select(schema.snapshots.c.credential, schema.snapshots.c.decision)
                             .where(schema.snapshots.c.run_id == report["run_id"])).all()
    by_type = {record.credential["token_type"]: record.decision for record in records}
    assert by_type["classic"]["action"] == "keep"
    assert by_type["fine_grained"]["action"] == "revoke"
    assert by_type["fine_grained"]["reason"] == "confirmed_compromise"


def test_migration_backfills_old_compromise_findings_as_classic(tmp_path):
    """Migrate a real revision-0001 database; preserve existing findings."""
    from pathlib import Path
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import create_engine, text

    database = create_engine(f"sqlite:///{tmp_path / 'old-findings.db'}")
    script = Path(__file__).resolve().parents[1] / "src/cpatreaper/migrations"
    config = Config()
    config.set_main_option("script_location", str(script))
    with database.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")
        connection.execute(text("INSERT INTO findings (id, owner_id, token_id, target, source, received_at) "
                                "VALUES ('old', 100, 777, 'target', 'test', '2026-12-08T00:00:00Z')"))
    with database.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with database.connect() as connection:
        result = connection.execute(text("SELECT token_type FROM findings WHERE id='old'")).scalar_one()
        version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    database.dispose()
    current_head = ScriptDirectory.from_config(config).get_current_head()
    assert current_head is not None
    assert result == "classic"
    assert version == current_head
