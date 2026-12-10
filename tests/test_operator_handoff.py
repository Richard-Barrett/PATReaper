"""Operator workflows must remain evidence-first and non-destructive."""
from __future__ import annotations

import json

import httpx
import pytest

from cpatreaper.domain import SafetyError
from cpatreaper.go_live import CONDITIONS, check_go_live
from cpatreaper.operator_cli import check, external_probe, main, prepare
from cpatreaper.release import REQUIRED_GATES


def test_generated_handoff_starts_blocked_and_never_overwrites(tmp_path, lab):
    destination = tmp_path / "private-handoff"
    result = prepare(destination, lab.settings)
    assert result["ready"] is False and result["mutations"] == 0
    assert result["files"] == 10
    cyber = json.loads((destination / "cyber-risk-808.json").read_text())
    release = json.loads((destination / "release-gates.json").read_text())
    assert cyber["target"] == lab.settings.target()
    assert set(cyber["conditions"]) == set(CONDITIONS)
    assert all(x["status"] == "BLOCKED" for x in cyber["conditions"].values())
    assert set(release["gates"]) == set(REQUIRED_GATES)
    assert all(x["status"] == "BLOCKED" for x in release["gates"].values())
    assert len(check_go_live(cyber, lab.settings)) >= 7
    assert "BLOCKED" in (destination / "status.csv").read_text()
    with pytest.raises(SafetyError, match="already_exists"):
        prepare(destination, lab.settings)
    assert json.loads((destination / "cyber-risk-808.json").read_text()) == cyber


def test_handoff_does_not_need_configuration_or_any_access(tmp_path):
    result = prepare(tmp_path / "without-secrets")
    assert result["github_requests"] == 0
    cyber = json.loads((tmp_path / "without-secrets/cyber-risk-808.json").read_text())
    assert cyber["target"] == "0" * 64


def test_operator_check_detects_unmet_external_controls_without_secrets(lab):
    result = check(lab.settings)
    assert not result["ready_for_external_review"]
    assert result["cyber_go_live_accepted"] is False
    assert "cleanup_not_on_required_twelve_hour_cadence" in result["failed_checks"]
    assert "primary_and_secondary_owner_configuration_missing" in result["failed_checks"]
    assert result["github_requests"] == result["mutations"] == 0
    assert "sqlite" not in str(result) and "Bearer" not in str(result)


def test_operator_check_can_inspect_database_read_only(lab):
    result = check(lab.settings, database=True, require_enforcement=True)
    assert result["database_observed"] is True
    assert "worker_heartbeat_unhealthy" in result["failed_checks"]
    assert "required_enforcement_not_healthy" in result["failed_checks"]


def test_probe_checks_heartbeat_schedule_and_enforcement():
    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False
            assert kwargs["timeout"] == 5
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def get(self, url):
            assert url == "https://internal.example.invalid/metrics"
            return httpx.Response(200, text="\n".join([
                "cpatreaper_worker_healthy 1", "cpatreaper_scheduled_scan_overdue 0",
                "cpatreaper_job_stuck 0", "cpatreaper_ready 1", "cpatreaper_enforcement_healthy 0"]))
    okay = external_probe("https://internal.example.invalid/metrics", client_factory=FakeClient)
    assert okay["healthy"] is True
    blocked = external_probe("https://internal.example.invalid/metrics", expect_enforcement=True,
                             client_factory=FakeClient)
    assert blocked["healthy"] is False
    assert blocked["security_acceptance_verified"] is False


def test_probe_requires_tls_and_rejects_redirects():
    with pytest.raises(ValueError, match="trusted_https"):
        external_probe("http://localhost:8080/metrics")
    class RedirectClient:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def get(self, *_):
            return httpx.Response(302, headers={"location": "https://attacker.invalid"})
    with pytest.raises(SafetyError, match="metrics_unavailable"):
        external_probe("https://internal.example.invalid/metrics", client_factory=RedirectClient)


def test_operator_command_returns_failure_on_blocked_readiness(lab, capsys):
    result = main(["check", "--config", str(lab.path / "config.json")])
    assert result == 2
    output = json.loads(capsys.readouterr().out)
    assert output["cyber_go_live_accepted"] is False


def test_operator_command_generates_clean_shell_handoff(tmp_path, capsys):
    result = main(["prepare", "--output", str(tmp_path / "handoff")])
    assert result == 0
    assert json.loads(capsys.readouterr().out)["ready"] is False


def test_capture_evidence_excludes_credential_and_starts_unapproved(lab, tmp_path):
    from cpatreaper.operator_cli import capture_evidence
    destination = tmp_path / "approved-private-path" / "observation.json"
    result = capture_evidence(lab.settings, destination)
    evidence = json.loads(destination.read_text())
    assert result["evidence_approved"] is False
    assert evidence["cyber_go_live_accepted"] is False
    assert evidence["two_completed_runs_about_twelve_hours_apart"] is False
    assert evidence["complete_enforcement_runs"] == []
    assert "credential" not in destination.read_text()
    with pytest.raises(SafetyError, match="already_exists"):
        capture_evidence(lab.settings, destination)


def test_integration_drill_is_dry_run_until_send(lab):
    from cpatreaper.config import Destination
    from cpatreaper.operator_cli import integration_drill
    settings = lab.settings.model_copy(update={"destinations": (Destination(
        name="oncall", kind="signed_webhook", url="https://relay.example.invalid/events",
        secret_file="/not/available"),)})
    result = integration_drill(settings, "oncall", "CHG-12345")
    assert result["http_accepted"] is False
    assert result["human_acknowledgement_verified"] is False
    with pytest.raises(SafetyError, match="ticket_required"):
        integration_drill(settings, "oncall", "TBD")


def test_integration_drill_uses_signed_synthetic_payload_and_requires_receipt(lab, tmp_path):
    import hmac
    from hashlib import sha256
    from cpatreaper.config import Destination
    from cpatreaper.operator_cli import integration_drill
    secret_path = tmp_path / "vault-synthetic"
    secret_path.write_text("synthetic-non-secret-material-of-adequate-length")
    settings = lab.settings.model_copy(update={"destinations": (Destination(
        name="oncall", kind="signed_webhook", url="https://relay.example.invalid/events",
        secret_file=str(secret_path)),)})
    seen = []
    class Accepted:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, url, content, headers):
            seen.append((url, content, headers))
            assert b"synthetic" in content and b"ghp_" not in content
            assert "Authorization" not in headers
            expected = hmac.new(secret_path.read_bytes(), headers["X-CPATReaper-Timestamp"].encode() + b"." + content,
                                sha256).hexdigest()
            assert headers["X-CPATReaper-Signature"] == "sha256=" + expected
            return httpx.Response(202)
    result = integration_drill(settings, "oncall", "CHG-12345", send=True, client_factory=Accepted)
    assert result["http_accepted"] is True
    assert result["human_acknowledgement_verified"] is False
    assert len(seen) == 1


def test_integration_drill_splunk_http_acceptance_not_index_proof(lab, tmp_path):
    from cpatreaper.config import Destination
    from cpatreaper.operator_cli import integration_drill
    secret_path = tmp_path / "hec-key"
    secret_path.write_text("synthetic-Hec-token")
    settings = lab.settings.model_copy(update={"destinations": (Destination(
        name="splunk", kind="splunk_hec", url="https://splunk.example.invalid/services/collector/event",
        secret_file=str(secret_path)),)})
    class HEC:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, url, content, headers):
            assert headers["Authorization"].startswith("Splunk ")
            assert b"operator_integration_drill" in content
            return httpx.Response(200, json={"code": 0})
    result = integration_drill(settings, "splunk", "CHG-12345", send=True, client_factory=HEC)
    assert result["http_accepted"] is True
    assert result["splunk_indexing_verified"] is False
    class Rejected(HEC):
        def post(self, url, content, headers):
            return httpx.Response(200, json={"code": 6, "text": "DO-NOT-PRINT-VENDOR-BODY"})
    with pytest.raises(SafetyError, match="delivery_unconfirmed") as exc:
        integration_drill(settings, "splunk", "CHG-12345", send=True, client_factory=Rejected)
    assert "DO-NOT-PRINT-VENDOR-BODY" not in str(exc.value)


def test_production_preflight_refuses_forged_or_unavailable_signatures(cloud_settings, tmp_path):
    from cpatreaper.config import Settings
    from cpatreaper.operator_cli import check
    from cpatreaper.domain import now
    profile = cloud_settings.model_dump(mode="json")
    profile.update(deployment="production", scan_interval_seconds=43200,
                   dev_sqlite_url=None, dev_api_key_file=None,
                   oidc_issuer="https://id.example.invalid", oidc_audience="cpatreaper",
                   oidc_jwks_url="https://id.example.invalid/keys",
                   operations_owners={"primary_subject": "spe-role-A", "secondary_subject": "spe-role-B",
                                      "runbook_url": "https://runbook.example.invalid/oncall"},
                   release_evidence_file=str(tmp_path / "release.json"),
                   release_signatures_file=str(tmp_path / "release.signatures.json"),
                   cyber_risk_808_evidence_file=str(tmp_path / "cyber.json"),
                   cyber_risk_808_signatures_file=str(tmp_path / "cyber.signatures.json"))
    settings = Settings.model_validate(profile)
    cyber = {"kind": "cpatreaper-cyber-risk-808", "target": settings.target(),
             "requested_by": "requester", "reviewed_at": now().isoformat(),
             "conditions": {name: {"status": "PASS", "owner": "SPE person",
                                   "reviewer": "Cyber person", "evidence_refs": ["change://CHG-98765"]}
                            for name in CONDITIONS}}
    release = {"kind": "cpatreaper-release", "target": settings.target(),
               "starts_at": now().isoformat(), "ends_at": "2099-01-01T00:00:00+00:00",
               "go_live": "2026-12-10T00:00:00+00:00", "migration_end": "2027-02-10T00:00:00+00:00",
               "gates": {name: {"status": "PASS", "owner": "SPE person",
                                "reviewer": "Cyber person", "evidence": "change://CHG-98765"}
                         for name in REQUIRED_GATES}}
    (tmp_path / "cyber.json").write_text(json.dumps(cyber))
    (tmp_path / "release.json").write_text(json.dumps(release))
    # A fully marked PASS document and an independently named reviewer are not
    # release evidence until both trusted, verified Ed25519 signatures exist.
    result = check(settings)
    assert result["ready_for_external_review"] is False
    assert "cyber_risk_808_signatures_invalid_or_untrusted" in result["failed_checks"]
    assert "release_evidence_signatures_invalid_or_untrusted" in result["failed_checks"]


def test_signature_assembly_validates_keys_roles_and_target(lab, tmp_path):
    from cpatreaper.operator_cli import assemble_signatures
    from cpatreaper.security import verify
    document = dict(lab.policy)
    document["target"] = lab.settings.target()
    signatures = lab.signatures(document)
    doc = tmp_path / "document.json"
    cyber = tmp_path / "cyber.json"
    platform = tmp_path / "platform.json"
    output = tmp_path / "combined.json"
    doc.write_text(json.dumps(document))
    cyber.write_text(json.dumps(signatures[0]))
    platform.write_text(json.dumps(signatures[1]))
    result = assemble_signatures(lab.settings, doc, cyber, platform, output)
    assert result["signers"] == 2 and result["cyber_go_live_accepted"] is False
    assert verify(document, json.loads(output.read_text()), lab.settings)
    with pytest.raises(SafetyError, match="already_exists"):
        assemble_signatures(lab.settings, doc, cyber, platform, output)
    with pytest.raises(SafetyError, match="roles_or_key_ids_invalid"):
        assemble_signatures(lab.settings, doc, platform, cyber, tmp_path / "bad.json")
    document["target"] = "other-target"
    doc.write_text(json.dumps(document))
    with pytest.raises(SafetyError):
        assemble_signatures(lab.settings, doc, cyber, platform, tmp_path / "wrong-target.json")
