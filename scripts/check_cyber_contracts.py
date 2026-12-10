#!/usr/bin/env python3
"""Fail closed if release examples or Cyber controls are accidentally weakened."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from cpatreaper.config import Settings
from cpatreaper.go_live import CONDITIONS

ROOT = Path(__file__).resolve().parents[1]


def validate() -> list[str]:
    failures: list[str] = []
    example = json.loads((ROOT / "config/cyber-risk-808.example.json").read_text())
    entries = example.get("conditions", {})
    if set(entries) != set(CONDITIONS):
        failures.append("cyber_risk_808_condition_set_modified")
    for name in CONDITIONS:
        if entries.get(name, {}).get("status") != "BLOCKED":
            failures.append("cyber_risk_example_must_start_blocked:" + name)
    profile = Settings.model_validate_json((ROOT / "config/cloud.production.example.json").read_text())
    if (profile.deployment != "production" or profile.mutations_enabled or
            profile.token_types != ("classic",) or profile.scan_interval_seconds != 43200):
        failures.append("production_sample_must_be_classic_only_and_dry_run_on_twelve_hours")
    alerts = yaml.safe_load((ROOT / "deploy/prometheus-alerts.yaml").read_text())
    names = {rule["alert"] for group in alerts["groups"] for rule in group["rules"]}
    required_alerts = {"CPATReaperMonitoringAbsent", "CPATReaperWorkerMissingOrStale",
                       "CPATReaperScheduledScanMissed", "CPATReaperEnforcementOverdue",
                       "CPATReaperJobStuck", "CPATReaperNotificationDeadLetter",
                       "CPATReaperUncertainRevocation", "CPATReaperRotationOverdue"}
    if not required_alerts <= names:
        failures.append("independent_monitoring_alert_contract_removed")
    search = (ROOT / "deploy/splunk/classic-pat-creation.spl").read_text()
    if not all(value in search for value in (
            "confirmed_classic_creation", "possible_classic_creation", "dedup event_id")):
        failures.append("splunk_must_alert_confirmed_and_uncertain_classic_creations")
    return failures


if __name__ == "__main__":
    errors = validate()
    print("\n".join(errors) if errors else "Cyber Risk-808 configuration contracts passed.")
    sys.exit(bool(errors))
