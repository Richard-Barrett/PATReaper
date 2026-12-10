"""Cyber Risk-808 evidence gates. Complete fields do not prove external evidence."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from cpatreaper.config import Settings
from cpatreaper.domain import instant, now

CONDITIONS = {
    "cleanup_12h_and_failure_alert": "Two scheduled cleanup cycles and independent process-death page",
    "classic_pat_creation_splunk_alert": "Observed classic creation events ingested and alerted in Splunk",
    "primary_secondary_ownership": "Named SPE primary and acknowledged secondary, escalation drill",
    "no_alternative_and_approved_vault": "Vendor/IdP written alternative analysis, compensating controls, approved Akeyless",
    "change_requests_and_sae": "Approved change records, SAE review, authorized destructive cutover",
    "rotation_90_day_capa": "Accepted CAPA, rotation tracking and safe cutover evidence",
    "assessment_inventory_scope": "Written decision whether discovery inventory is migration planning scope",
}


def check_go_live(document: dict[str, Any], settings: Settings) -> list[str]:
    errors = []
    if document.get("kind") != "cpatreaper-cyber-risk-808" or document.get("target") != settings.target():
        errors.append("cyber_risk_target_or_schema_mismatch")
    if not isinstance(document.get("requested_by"), str) or not document["requested_by"].strip():
        errors.append("cyber_risk_requester_missing")
    try:
        reviewed = instant(document["reviewed_at"])
        if not now() - timedelta(days=30) <= reviewed <= now() + timedelta(minutes=5):
            errors.append("cyber_risk_evidence_review_stale_or_future")
    except (KeyError, TypeError, ValueError, AttributeError):
        errors.append("cyber_risk_review_date_invalid")
    conditions = document.get("conditions")
    if not isinstance(conditions, dict) or set(conditions) != set(CONDITIONS):
        errors.append("cyber_risk_condition_set_incomplete")
        return errors
    for key in CONDITIONS:
        entry = conditions[key]
        if not isinstance(entry, dict) or entry.get("status") != "PASS":
            errors.append(key + "_not_accepted")
            continue
        owner = entry.get("owner")
        reviewer = entry.get("reviewer")
        refs = entry.get("evidence_refs")
        if (not isinstance(owner, str) or not isinstance(reviewer, str) or
                len(owner.strip()) < 3 or len(reviewer.strip()) < 3 or
                owner.strip().casefold() == reviewer.strip().casefold() or
                any(bad in (owner + reviewer).upper() for bad in ("TBD", "REPLACE", "UNKNOWN"))):
            errors.append(key + "_owners_or_reviewers_invalid")
        if (not isinstance(refs, list) or len(refs) < 1 or
                any(not isinstance(ref, str) or len(ref.strip()) < 8 or
                    any(bad in ref.upper() for bad in ("TBD", "REPLACE", "UNKNOWN")) for ref in refs)):
            errors.append(key + "_evidence_refs_missing")
    return errors
