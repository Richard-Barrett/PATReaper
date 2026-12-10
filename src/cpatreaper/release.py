"""Signed release evidence records completeness, not external evidence authenticity."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, instant, now
from cpatreaper.go_live import check_go_live
from cpatreaper.security import verify

REQUIRED_GATES = tuple(f"G{index:02}" for index in range(1, 31))


def check_release(document: dict[str, Any], settings: Settings) -> list[str]:
    problems = []
    if document.get("kind") != "cpatreaper-release" or document.get("target") != settings.target():
        problems.append("release_target_or_schema_mismatch")
    try:
        if not instant(document["starts_at"]) <= now() < instant(document["ends_at"]):
            problems.append("release_not_current")
        go_live, end = instant(document["go_live"]), instant(document["migration_end"])
        if end < go_live:
            problems.append("migration_dates_invalid")
    except (ValueError, TypeError, KeyError, AttributeError):
        problems.append("release_dates_unconfirmed")
    gates = document.get("gates", {})
    if not isinstance(gates, dict) or set(gates) != set(REQUIRED_GATES):
        problems.append("required_gate_set_incomplete")
        return problems
    for key in REQUIRED_GATES:
        gate = gates[key]
        valid = isinstance(gate, dict) and gate.get("status") == "PASS"
        if valid:
            valid = all(isinstance(gate.get(field), str) and bool(gate[field].strip())
                        and not any(word in gate[field].upper() for word in ("TBD", "REPLACE", "CONFIRM", "UNKNOWN"))
                        for field in ("owner", "reviewer", "evidence"))
            valid = valid and gate["owner"].strip().casefold() != gate["reviewer"].strip().casefold()
        if not valid:
            problems.append(key + "_not_verified")
    return problems


def require_release(settings: Settings) -> None:
    if settings.deployment != "production":
        return
    if not settings.release_evidence_file or not settings.release_signatures_file:
        raise SafetyError("release_evidence_missing")
    document = json.loads(Path(settings.release_evidence_file).read_text())
    signatures = json.loads(Path(settings.release_signatures_file).read_text())
    verify(document, signatures, settings)
    if check_release(document, settings):
        raise SafetyError("release_gates_not_satisfied")
    if not settings.cyber_risk_808_evidence_file or not settings.cyber_risk_808_signatures_file:
        raise SafetyError("cyber_risk_808_evidence_missing")
    cyber_document = json.loads(Path(settings.cyber_risk_808_evidence_file).read_text())
    cyber_signatures = json.loads(Path(settings.cyber_risk_808_signatures_file).read_text())
    verify(cyber_document, cyber_signatures, settings)
    if check_go_live(cyber_document, settings):
        raise SafetyError("cyber_risk_808_gates_not_satisfied")
