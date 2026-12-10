"""Cyber Risk-808 control behavior; all credentials and audit events are synthetic."""
from __future__ import annotations

import gzip
import json
from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import update

from cpatreaper import schema as s
from cpatreaper.audit_stream import classify, parse_audit_file, summarize
from cpatreaper.config import OperationsOwners, Settings
from cpatreaper.domain import SafetyError, now
from cpatreaper.go_live import CONDITIONS, check_go_live
from cpatreaper.lifecycle import RotationObligation, reminder_stage
from cpatreaper.worker import schedule_bucket, tick


def test_production_cadence_requires_exact_twelve_hours(cloud_settings):
    basic = cloud_settings.model_dump(mode="json")
    basic.update(deployment="production", mutations_enabled=True,
        dev_sqlite_url=None, dev_api_key_file=None,
        oidc_issuer="https://id.example.invalid", oidc_audience="cpatreaper",
        oidc_jwks_url="https://id.example.invalid/keys",
        release_evidence_file="/etc/cpatreaper/release.json",
        release_signatures_file="/etc/cpatreaper/release.sig.json",
        cyber_risk_808_evidence_file="/etc/cpatreaper/cyber-risk.json",
        cyber_risk_808_signatures_file="/etc/cpatreaper/cyber-risk.sig.json",
        operations_owners={"primary_subject": "spe-primary-id", "secondary_subject": "spe-secondary-id",
                           "runbook_url": "https://runbooks.example.invalid/reaper"})
    with pytest.raises(ValidationError, match="twelve_hour"):
        Settings.model_validate(basic)
    basic["scan_interval_seconds"] = 43200
    assert Settings.model_validate(basic).scan_interval_seconds == 43200
    basic["operations_owners"] = None
    with pytest.raises(ValidationError, match="primary_and_secondary"):
        Settings.model_validate(basic)
    basic["operations_owners"] = {"primary_subject": "same", "secondary_subject": "same",
                                  "runbook_url": "https://runbooks.example.invalid/reaper"}
    with pytest.raises(ValidationError, match="distinct_confirmed"):
        Settings.model_validate(basic)


def test_utc_schedule_is_stable_at_midnight_and_noon(lab):
    settings = lab.settings.model_copy(update={"scan_interval_seconds": 43200})
    assert schedule_bucket(settings, 86400 - 1) == 1
    assert schedule_bucket(settings, 86400) == 2
    assert schedule_bucket(settings, 86400 + 43200) == 3
    offset = settings.model_copy(update={"schedule_offset_seconds": 3600})
    assert schedule_bucket(offset, 86400 + 3599) == 1
    assert schedule_bucket(offset, 86400 + 3600) == 2


def test_worker_heartbeat_and_schedule_tracking(lab):
    assert lab.store.status()["worker_healthy"] is False
    assert lab.store.status()["worker_heartbeat_age_seconds"] is None
    lab.store.heartbeat_worker()
    assert lab.store.status()["worker_healthy"] is True
    result = tick(lab.settings, lab.store, lab.provider)
    assert result["status"] == "complete"
    assert lab.store.status()["scheduled_scan_overdue"] is False
    assert lab.store.status()["last_scheduled_enqueue_age_seconds"] >= 0
    # A second tick in the same bucket creates no extra scheduled work.
    assert tick(lab.settings, lab.store, lab.provider) is None
    assert len(lab.store.recent("jobs")) == 1
    with pytest.raises(SafetyError, match="not_allowed"):
        lab.store._set_operational_state("paused", False)


def test_stale_worker_independently_detected(lab):
    lab.store.heartbeat_worker()
    past = (now() - timedelta(minutes=10)).isoformat()
    lab.store._set_operational_state("worker_heartbeat_at", past)
    result = lab.store.status()
    assert result["worker_healthy"] is False
    assert result["worker_heartbeat_age_seconds"] >= 600


def test_stuck_running_job_detected(lab):
    identifier = lab.store.enqueue("scan", {"enforce": False})
    lab.store.claim_job()
    with lab.store.transaction() as tx:
        tx.execute(update(s.jobs).where(s.jobs.c.id == identifier).values(
            updated_at=(now() - timedelta(hours=3)).isoformat()))
    assert lab.store.status()["job_stuck"] is True


def rotation(now_at=None):
    t = now_at or now()
    return {"id": "scim-rotation-001", "token_reference": "approved-reference:scimprovisioning001",
            "token_type": "scim", "purpose": "provisioning", "owner_subject": "iam-service-owner",
            "change_ticket": "CHG-12345", "issued_at": (t - timedelta(days=70)).isoformat(),
            "due_at": (t + timedelta(days=20)).isoformat()}


def test_rotation_cap_independent_review_and_audit(lab):
    doc = rotation()
    assert lab.store.register_rotation(doc, "platform-operator") == doc["id"]
    with pytest.raises(SafetyError, match="already_registered"):
        lab.store.register_rotation(doc, "platform-operator")
    assert lab.store.notify_rotation_deadlines() == 1
    assert lab.store.notify_rotation_deadlines() == 0
    assert any(row["document"]["type"] == "rotation_deadline_approaching"
               for row in lab.store.recent("events"))
    lab.store.submit_rotation_evidence(doc["id"], "platform-operator",
                                       "change://CHG-12345/revoked-and-replaced")
    with pytest.raises(SafetyError, match="independent_rotation_reviewer"):
        lab.store.verify_rotation(doc["id"], "platform-operator")
    with pytest.raises(SafetyError, match="independent_rotation_reviewer"):
        lab.store.verify_rotation(doc["id"], "  PLATFORM-OPERATOR ")
    lab.store.verify_rotation(doc["id"], "independent-cyber-reviewer")
    assert lab.store.recent("rotations")[0]["status"] == "verified"
    assert lab.store.notify_rotation_deadlines() == 0



def test_future_issue_date_cannot_delay_rotation_clock(lab):
    doc = rotation()
    doc["issued_at"] = (now() + timedelta(days=1)).isoformat()
    doc["due_at"] = (now() + timedelta(days=89)).isoformat()
    with pytest.raises(SafetyError, match="rotation_issuance_must_be_confirmed"):
        lab.store.register_rotation(doc, "platform-operator")
    assert lab.store.recent("rotations") == []


def test_expired_rotation_blocks_ready_and_notifies(lab):
    t = now() - timedelta(days=22)
    item = rotation(t)
    lab.store.register_rotation(item, "platform-operator")
    status = lab.store.status()
    assert status["rotation_overdue_count"] == 1
    assert status["ready"] is False
    assert lab.store.notify_rotation_deadlines() == 1
    assert lab.store.notify_rotation_deadlines() == 0
    assert any(x["document"]["type"] == "rotation_overdue" for x in lab.store.recent("events"))


def test_rotation_model_rejects_over_90_days_and_token_values():
    doc = rotation()
    doc["due_at"] = (now() + timedelta(days=91)).isoformat()
    with pytest.raises(ValidationError, match="ninety_days"):
        RotationObligation.model_validate(doc)
    doc = rotation()
    doc["token_reference"] = "ghp_" + "SYNTHETIC" * 4
    with pytest.raises(ValidationError):
        RotationObligation.model_validate(doc)
    assert reminder_stage(31 * 86400) == 0
    assert reminder_stage(29 * 86400) == 1
    assert reminder_stage(4 * 86400) == 3
    assert reminder_stage(-1) == 5


def test_golive_requires_independently_reviewed_evidence(lab):
    doc = {"kind": "cpatreaper-cyber-risk-808", "target": lab.settings.target(),
           "requested_by": "requester", "reviewed_at": now().isoformat(),
           "conditions": {key: {"status": "BLOCKED", "owner": None,
                                   "reviewer": None, "evidence_refs": []} for key in CONDITIONS}}
    assert len([x for x in check_go_live(doc, lab.settings) if x.endswith("_not_accepted")]) == 7
    for record in doc["conditions"].values():
        record.update(status="PASS", owner="SPE owner", reviewer="Cyber reviewer",
                      evidence_refs=["evidence://approved-and-reviewed"])
    assert not check_go_live(doc, lab.settings)
    doc["conditions"]["primary_secondary_ownership"]["reviewer"] = "SPE owner"
    assert "primary_secondary_ownership_owners_or_reviewers_invalid" in check_go_live(doc, lab.settings)
    doc["conditions"]["primary_secondary_ownership"]["reviewer"] = "  SPE OWNER "
    assert "primary_secondary_ownership_owners_or_reviewers_invalid" in check_go_live(doc, lab.settings)


def test_github_audit_classification_does_not_confuse_token_types():
    fg = classify({"action": "personal_access_token.create", "_document_id": "fg-event-123"})
    assert fg is not None and fg.classification == "fine_grained_creation"
    classic = classify({"action": "oauth_access.create", "_document_id": "classic-123",
                        "programmatic_access_type": "personal_access_token", "actor": "example-user"})
    assert classic is not None and classic.classification == "confirmed_classic_creation"
    ambiguous = classify({"action": "oauth_access.create", "_document_id": "ambiguous-123"})
    assert ambiguous is not None and ambiguous.classification == "possible_classic_creation"
    oauth = classify({"action": "oauth_access.create", "programmatic_access_type": "oauth_app"})
    assert oauth is not None and oauth.classification == "possible_classic_creation"
    assert classify({"action": "repo.create"}) is None
    assert "ghp_" not in classic.model_dump_json()


def test_github_audit_gzip_stream_is_bounded_and_sanitized(tmp_path):
    src = tmp_path / "2026-12-10.json.log.gz"
    records = [{"action": "oauth_access.create", "_document_id": "classic-123",
                "programmatic_access_type": "personal_access_token",
                "hashed_token": "sensitive-hash-not-for-splunk", "actor": "alice"},
               {"action": "personal_access_token.create", "_document_id": "fg-event-123"},
               {"action": "oauth_access.create", "_document_id": "classic-123"}]
    src.write_bytes(gzip.compress("\n".join(json.dumps(r) for r in records).encode()))
    signals, counts = summarize(src)
    assert counts == {"processed": 3, "confirmed_classic_creation": 1,
                      "possible_classic_creation": 0, "fine_grained_creation": 1}
    assert len(signals) == 2
    assert "sensitive-hash" not in json.dumps([s.model_dump() for s in signals])
    assert len(list(parse_audit_file(src))) == 3
    src.write_bytes(b"not json")
    with pytest.raises(SafetyError, match="audit_event_json_invalid"):
        summarize(src)
    src.write_bytes(b"")
    with pytest.raises(SafetyError, match="audit_file_empty"):
        summarize(src)


def test_owner_acknowledgement_is_not_inferred():
    with pytest.raises(ValidationError):
        OperationsOwners(primary_subject="TBD", secondary_subject="TBD",
                         runbook_url="https://runbooks.example.invalid/cpatreaper")


def test_cyber_control_contracts_persist():
    import importlib.util
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('cyber_controls', root / 'scripts/check_cyber_contracts.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.validate() == []
