"""Operator handoff and safe readiness diagnostics; no mutation or hidden attestation.

All generated compliance records start BLOCKED. This tool intentionally has
no ability to approve an exception, change a GitHub PAT, or fabricate receipts.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import re
import sys
from uuid import uuid4
from datetime import timezone
from pathlib import Path
from textwrap import dedent
from typing import Any

import httpx

from patreaper.config import Settings, https
from patreaper.domain import SafetyError, canonical, now
from patreaper.go_live import CONDITIONS, check_go_live
from patreaper.release import REQUIRED_GATES, check_release


ZERO_TARGET = "0" * 64


HANDOFF_DOCS = {
    "00-START-HERE.md": """
        # Cyber Risk-808 deployment handoff

        > **DO NOT CLAIM GO-LIVE ACCEPTED.** All six screenshot conditions and the separate
        > assessment-scope question begin BLOCKED. Actual owners must attach independently
        > reviewed evidence and sign the real production release outside source control.

        ```mermaid
        flowchart LR
            SPE[Managed host and 12-hour cycles] --> Evidence[Verified evidence]
            Cyber[S3/Splunk event and alert test] --> Evidence
            IAM[Akeyless and 90-day cutover] --> Evidence
            Owners[Primary and secondary response drill] --> Evidence
            Change[SAE and approved change requests] --> Evidence
            GitHub[Native capability and scope proof] --> Evidence
            Evidence --> Sign[Independent Cyber and Platform signoff]
            Sign --> Release[Explicit production release decision]
        ```

        ## Actual order of work

        1. SPE supplies a managed container host, approved database and Akeyless-injected
           secrets; imports the signed policy in **dry-run** mode. See `01-SPE-HOSTING.md`.
        2. Cyber configures the existing native S3 audit feed into the approved Splunk
           path (direct or S3/SQS bridge), then performs the classic-event coverage
           probe. See `02-CYBER-SPLUNK.md` and `04-GITHUB-COVERAGE.md`.
        3. Both named responders acknowledge ownership; independently page the backup.
           See `03-OWNERSHIP-ACK.md`.
        4. Obtain the vendor/IdP no-alternative response and sign the exact assessment
           inventory scope; do not equate organization authorization removal with global
           PAT destruction. See `04-GITHUB-COVERAGE.md`.
        5. Approve changes/SAE, record the rotation CAPA, perform live cutover tests,
           and attach real evidence references to `cyber-risk-808.json` and
           `release-gates.json`. See `05-CHANGE-AND-SAE.md`, `06-CAPA-90D.md`.
        6. Verify two *real* twelve-hour runs and deliberately kill the worker to prove
           independent paging. Cyber reviews all six conditions and the scope decision,
           signs the evidence alongside Platform, and explicitly authorizes enforcement.

        **Never commit this folder to a public repository.** It is designed to hold
        sensitive review notes, named contacts, and internal evidence references.
    """,
    "01-SPE-HOSTING.md": """
        # SPE hosting and operations acceptance

        ```mermaid
        flowchart TD
            Change[Approved infrastructure change] --> Host[Managed host and DB]
            Host --> Vault[Vault workload identity and file injection]
            Vault --> Dry[Dry-run installed service]
            Dry --> Monitor[Independent heartbeat and schedule alert]
            Monitor --> Drill[Kill/restart worker and page backup]
            Drill --> Sign[Evidence for Cyber reviewer]
        ```

        ## Operator checklist (complete in approved change system)

        - [ ] Approved target and runtime owner; restricted internal repository and
              immutable image digest. No workstation-only or system32 execution.
        - [ ] PostgreSQL TLS, database role restrictions, schema migrations, backup and
              restore test; independent monitoring not hosted solely beside worker.
        - [ ] Akeyless workload identity delivers file secrets under `/run/secrets/`;
              test revoked/empty secret and key rotation; no plaintext environment PATs.
        - [ ] OIDC issuer/JWKS, access control, approved CA chain, firewall/egress and
              installation permissions validated.
        - [ ] Production config sets 43200-second UTC interval, mutations disabled;
              audit `patreaper-operator check --config ... --database` report.
        - [ ] Collect two scheduled run IDs twelve hours apart and verify inventory,
              outcomes, timing, full coverage and alert routing.
        - [ ] Deliberately stop worker; obtain external page and primary/backup
              acknowledgement evidence; restart and reconcile without duplicate mutation.
        - [ ] Test paused/no-policy/DB-down/rate-limited cases and alert escalation.

        **Copy commands from** `docs/DEPLOYMENT-12H.md` and
        `docs/EXTERNAL-READINESS.md`; these are source templates, not approvals.

        Host change ID: __________    Approved image digest: __________

        Runtime service URL (internal): __________    Monitoring owner: __________

        Cycle A run ID/time: __________    Cycle B run ID/time: __________

        Page route / test receipt / responder acknowledgement: __________
    """,
    "02-CYBER-SPLUNK.md": """
        # Cyber event visibility and Splunk signoff

        ```mermaid
        flowchart TD
            GitHub[Native GitHub audit] --> S3[Cyber S3 destination]
            S3 --> SQS[Approved SQS notifications and DLQ]
            SQS --> Bridge[Allowlisted audit SQS consumer]
            Bridge --> HEC[Splunk HEC]
            HEC --> Search[Deduplicated saved search]
            Search --> Cyber[Cyber-owned alert and evidence]
        ```

        - [ ] Confirm GitHub's **actual** native audit event for classic PAT creation;
              `personal_access_token.create` describes fine-grained creation.
        - [ ] Exercise **approved and unapproved classic** disposable PAT creation;
              correlate timestamp, actor, immutable token ID and audit event. A missing
              event must be an explicit blocker, not silently reclassified.
        - [ ] Confirm S3 objects -> SQS notification -> bridge -> HEC indexed event;
              monitor SQS oldest-message age, DLQ, source stream freshness, Splunk HEC
              errors, saved-search scheduling and delivery receipts.
        - [ ] Validate classic-confirmed and *possible-classic* search pathways;
              avoid treating ambiguous OAuth events as proven PAT creation.
        - [ ] Confirm duplicate SQS deliveries do not generate repeated human pages
              (dedup on `event_id` or `batch_id`) and broken records reach DLQ.
        - [ ] Test outage, replay, security review, alert ownership, retention and
              missing-stream paging. No raw token or hash should enter this bridge.

        Source AWS account / bucket / object prefix (approved reference only): ______

        Splunk index / saved search / alert ownership record: ______

        Approved classic token probe / audit ID / Splunk event ID: ______

        Alert ID / delivery receipt / Cyber reviewer: ______
    """,
    "03-OWNERSHIP-ACK.md": """
        # Primary and backup SPE acknowledgement

        ```mermaid
        flowchart LR
            Alert[Independent alert] --> Primary[Primary SPE responder]
            Primary -->|No acknowledgement| Backup[Backup SPE responder]
            Backup --> Drill[Live simulated incident]
            Drill --> Cyber[Cyber-reviewed receipt]
        ```

        Primary account ID: __________    Acknowledgement/ticket: __________

        Secondary account ID: __________    Acknowledgement/ticket: __________

        On-call schedule ID: __________    Page destination: __________

        Primary acknowledgement result: __________

        Secondary failover drill date/time: __________

        Alert/escalation incident ID and reviewer: __________

        A configured name is not proof that a person accepted a duty. A named
        reviewer must confirm both acknowledgements before marking complete.
    """,
    "04-GITHUB-COVERAGE.md": """
        # Native GitHub capability and scope decisions

        ```mermaid
        flowchart TD
            UseCase[Assessment / migration / IAM use case] --> Auth{App or fine-grained alternative?}
            Auth -->|Supported| Prefer[Prefer supported least-privilege auth]
            Auth -->|Tested unsupported| Classic[Document classic PAT exception]
            Classic --> Scope[Exact token scope, lifetime and vault]
            Scope --> Verify[Verify revocation effect in real environment]
            Verify --> Cyber[Independent Cyber acceptance]
        ```

        | Use case | Exact tool/version/endpoint | Auth alternatives tested | Evidence owner | Vendor response |
        | --- | --- | --- | --- | --- |
        | Assessment inventory | Pending | Pending | Pending | Pending |
        | Migration planning | Pending | Pending | Pending | Pending |
        | Migration execution (separate partner scope) | Pending | Pending | Pending | Pending |
        | SCIM/IAM provisioning | Pending | Pending | Pending | Pending |

        Must capture written decision whether assessment-inventory endpoints fall under
        the stated migration-planning acceptance. Cloud SAML organization grant removal
        **must not be called global classic PAT deletion.** Provide a real proof of the
        selected endpoint's removal effect and document any enterprise-only access.

        GitHub environment and version proof: ______

        Written vendor/IdP alternative statement: ______

        Assessment inventory scope decision / approving parties: ______

        Same-owner approved/unapproved classic PAT test evidence: ______
    """,
    "05-CHANGE-AND-SAE.md": """
        # Change records and SAE approval package

        ```mermaid
        flowchart TD
            Draft[Change request] --> SAE[SAE architecture/security review]
            SAE --> Approved{Approved?}
            Approved -->|No| Block[Enforcement remains disabled]
            Approved -->|Yes| Dry[Deploy dry-run and test]
            Dry --> Window[Separate approved destructive change]
            Window --> Evidence[Post-change proof and signoff]
        ```

        Record application/service ID, production image digest, owner and secondary,
        host/network/CA and least-privilege GitHub App configuration, PostgreSQL
        migration/backup steps, Akeyless references, Cyber Splunk ingestion, paging,
        a defined change window, failure containment, notification routing, and
        **forward recovery** (revoked PATs cannot be rolled back).

        SAE review ID/status: ______    Deploy change ID/status: ______

        Destructive change approval ID/status: ______    Window (UTC): ______

        Pre-change database backup ID / restore test reference: ______

        Dry-run result / user communication record: ______

        Post-change effect validation and closeout approver: ______
    """,
    "06-CAPA-90D.md": """
        # Ninety-day CAPA and token lifecycle handoff

        ```mermaid
        flowchart LR
            Issue[Tracked credential issued] --> Due[Earlier of due date and +90 days]
            Due --> Notice[Automated 30/15/5/1-day notices]
            Notice --> Rotate[Approved replacement and cutover]
            Rotate --> Revoke[Verify prior credential access removed]
            Revoke --> Review[Independent Cyber verification]
            Review --> CAPA[CAPA closure]
        ```

        CAPA must be opened in the approved corrective-action system. The application
        can track deadlines and external evidence but cannot verify that a vault or
        identity-provider rotation took place without a real integration/test.

        CAPA case ID: ______    IAM owner: ______    Cyber reviewer: ______

        Token purpose: discovery / migration / provisioning (select one)

        Reference-only credential ID (never paste PAT value): ______

        Issue date (UTC): ______    Deadline (UTC): ______

        Approved change and replacement cutover result: ______

        Old credential proven inaccessible (API or IdP evidence): ______

        New credential proven functional, safety rollback plan: ______

        Independent review/closure evidence: ______
    """,
}


def _blocked_templates(target: str) -> dict[str, Any]:
    cyber = {"kind": "patreaper-cyber-risk-808", "target": target,
             "requested_by": "REPLACE-REQUESTER", "reviewed_at": None,
             "conditions": {key: {"status": "BLOCKED", "owner": None, "reviewer": None,
                                   "evidence_refs": []} for key in CONDITIONS}}
    release = {"kind": "patreaper-release", "target": target,
               "requested_by": "REPLACE-REQUESTER", "starts_at": None, "ends_at": None,
               "go_live": None, "migration_end": None,
               "gates": {key: {"status": "BLOCKED", "owner": None, "reviewer": None, "evidence": None}
                         for key in REQUIRED_GATES}}
    return {"cyber-risk-808.json": cyber, "release-gates.json": release}


def prepare(out: Path, settings: Settings | None = None) -> dict[str, Any]:
    """Refuse to overwrite a directory; emit no secrets or approved records."""
    if out.exists():
        raise SafetyError("handoff_directory_already_exists")
    out.mkdir(parents=True, mode=0o700)
    try:
        for name, raw in HANDOFF_DOCS.items():
            file = out / name
            file.write_text(dedent(raw).strip() + "\n", encoding="utf-8")
            file.chmod(0o600)
        templates = _blocked_templates(settings.target() if settings else ZERO_TARGET)
        for name, template in templates.items():
            file = out / name
            file.write_text(json.dumps(template, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            file.chmod(0o600)
        with (out / "status.csv").open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["condition", "status", "accountable_owner", "independent_reviewer", "evidence_ref"])
            for key in CONDITIONS:
                writer.writerow([key, "BLOCKED", "", "", ""])
        (out / "status.csv").chmod(0o600)
    except BaseException:
        # The uncompleted folder is intentionally left for operator inspection; it
        # must not be mistaken for a completed handoff because files are absent.
        raise
    return {"status": "created_blocked_templates", "files": len(HANDOFF_DOCS) + 3,
            "ready": False, "github_requests": 0, "mutations": 0}


def _check_secret_ref(label: str, path: str | None, warnings: list[str], failures: list[str]) -> None:
    if not path:
        failures.append(label + "_not_configured")
        return
    target = Path(path)
    try:
        stat = target.stat()
        if not target.is_file() or stat.st_size == 0:
            failures.append(label + "_not_nonempty_file")
        elif os.name == "posix" and stat.st_mode & 0o007:
            warnings.append(label + "_readable_by_all_users_check_vault_projection")
    except OSError:
        failures.append(label + "_not_accessible")


def check(settings: Settings, database: bool = False, require_enforcement: bool = False) -> dict[str, Any]:
    """Run only read-only local validation. No GitHub, Akeyless or Splunk calls."""
    failures: list[str] = []
    warnings: list[str] = []
    if settings.deployment != "production":
        warnings.append("not_a_production_configuration")
    if settings.mutations_enabled:
        warnings.append("mutations_enabled_manual_review_required")
    else:
        warnings.append("mutations_disabled_by_default")
    if settings.scan_interval_seconds != 43200:
        failures.append("cleanup_not_on_required_twelve_hour_cadence")
    if settings.operations_owners is None:
        failures.append("primary_and_secondary_owner_configuration_missing")
    if not settings.destinations or not any(dest.kind == "splunk_hec" for dest in settings.destinations):
        failures.append("patreaper_splunk_destination_not_configured")
    if not settings.destinations or not any(dest.kind == "signed_webhook" for dest in settings.destinations):
        failures.append("external_owner_notification_relay_not_configured")
    if settings.deployment == "production":
        if settings.mode == "cloud_saml":
            _check_secret_ref("github_app_private_key", settings.app_key_file, warnings, failures)
        if settings.mode == "ghes":
            _check_secret_ref("ghes_admin_credential", settings.ghes_admin_token_file, warnings, failures)
        if settings.database_url_file or os.environ.get("PATREAPER_DATABASE_URL_FILE"):
            _check_secret_ref("database_url_file", os.environ.get("PATREAPER_DATABASE_URL_FILE") or settings.database_url_file,
                              warnings, failures)
        else:
            warnings.append("database_url_file_not_configured_review_secret_delivery")
        for dest in settings.destinations:
            _check_secret_ref("notification_secret_" + dest.name, dest.secret_file, warnings, failures)
        for name, path, signature_path in (
                ("cyber_risk_808", settings.cyber_risk_808_evidence_file,
                 settings.cyber_risk_808_signatures_file),
                ("release_evidence", settings.release_evidence_file,
                 settings.release_signatures_file)):
            if not path:
                failures.append(name + "_not_configured")
                continue
            try:
                doc = json.loads(Path(path).read_text(encoding="utf-8"))
                failures.extend((name + "_" + value) for value in (
                    check_go_live(doc, settings) if name == "cyber_risk_808" else check_release(doc, settings)))
            except (OSError, ValueError, TypeError):
                failures.append(name + "_missing_or_invalid")
                continue
            if not signature_path:
                failures.append(name + "_signature_file_not_configured")
                continue
            try:
                from patreaper.security import verify
                signatures = json.loads(Path(signature_path).read_text(encoding="utf-8"))
                verify(doc, signatures, settings)
            except Exception:
                failures.append(name + "_signatures_invalid_or_untrusted")
    status: dict[str, Any] | None = None
    if database:
        try:
            from patreaper.store import Store
            with_store = Store(settings)
            try:
                with_store.check_target()
                status = with_store.status()
            finally:
                with_store.close()
            if not status["worker_healthy"]:
                failures.append("worker_heartbeat_unhealthy")
            if status["scheduled_scan_overdue"]:
                failures.append("twelve_hour_schedule_overdue")
            if status["dead_notifications"]:
                failures.append("dead_notification_backlog")
            if status["rotation_overdue_count"]:
                failures.append("rotation_overdue")
            if require_enforcement and not status["enforcement_healthy"]:
                failures.append("required_enforcement_not_healthy")
        except Exception as exc:
            failures.append("database_check_failed_" + (str(exc) if isinstance(exc, SafetyError)
                                                       else type(exc).__name__))
    # No external acceptance is ever inferred from a syntactically complete record.
    return {"ready_for_external_review": not failures,
            "cyber_go_live_accepted": False, "checked_at": now().astimezone(timezone.utc).isoformat(),
            "config_mode": settings.mode, "github_requests": 0, "mutations": 0,
            "failed_checks": sorted(set(failures)), "warnings": sorted(set(warnings)),
            "database_observed": status is not None}


def capture_evidence(settings: Settings, output: Path) -> dict[str, Any]:
    """Create a restricted local evidence snapshot, never an acceptance certificate.

    Exports only sanitized run IDs/timestamps and control health, not individual
    credential metadata or entire provider responses. Never overwrites evidence.
    """
    if output.exists():
        raise SafetyError("evidence_output_already_exists")
    from patreaper.store import Store
    store = Store(settings)
    try:
        store.check_target()
        status = store.status()
        recent = store.recent("runs", limit=100)
    finally:
        store.close()
    completed = [row for row in recent if row["mode"] == "enforce" and row["status"] == "complete"]
    observed = completed[:2]
    public_runs = [{"run_id": row["id"], "started_at": row["started_at"],
                    "finished_at": row["finished_at"], "status": row["status"]} for row in observed]
    interval_valid = False
    if len(observed) >= 2:
        try:
            from patreaper.domain import instant
            spacing = abs((instant(observed[0]["started_at"]) - instant(observed[1]["started_at"])).total_seconds())
            interval_valid = abs(spacing - 43200) <= settings.max_execution_seconds + settings.scheduled_scan_grace_seconds
        except (KeyError, ValueError, TypeError):
            pass
    report = {"kind": "patreaper-unapproved-observation", "created_at": now().isoformat(),
              "target": settings.target(), "github_requests": 0, "github_mutations": 0,
              "complete_enforcement_runs": public_runs,
              "two_completed_runs_about_twelve_hours_apart": interval_valid,
              "runtime_health": {key: status[key] for key in (
                  "worker_healthy", "scheduled_scan_overdue", "enforcement_overdue",
                  "job_stuck", "enforcement_healthy", "unresolved_actions",
                  "dead_notifications", "rotation_overdue_count")},
              "independent_pager_acknowledgement_proved": False,
              "github_native_classic_creation_coverage_proved": False,
              "splunk_saved_search_and_alert_receipt_proved": False,
              "akeyless_vault_provenance_proved": False,
              "sae_change_approved": False,
              "capa_live_rotation_verified": False,
              "cyber_go_live_accepted": False,
              "observation_sufficient_for_cyber_review": interval_valid and bool(status["enforcement_healthy"])}
    output.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    # Exclusive creation with mode 0600 at OPEN time avoids leaking sensitive
    # operational timestamps before a later chmod call can run.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return {"status": "unapproved_snapshot_saved", "target": settings.target(),
            "two_runs_observed": len(public_runs), "two_runs_spaced": interval_valid,
            "evidence_approved": False, "github_requests": 0}


def external_probe(url: str, *, expect_enforcement: bool = False, ca_bundle: str | None = None,
                   client_factory: Any = httpx.Client) -> dict[str, Any]:
    """Read `/metrics` externally, requiring https (and not exposing credentials)."""
    endpoint = https(url)
    if not endpoint.endswith("/metrics"):
        raise SafetyError("expected_internal_metrics_endpoint")
    data: dict[str, float] = {}
    with client_factory(timeout=5, verify=ca_bundle or True, follow_redirects=False) as client:
        response = client.get(endpoint)
        if response.status_code != 200 or len(response.content) > 50000:
            raise SafetyError("external_metrics_unavailable")
        metric_prefix = "patreaper_"
        for line in response.text.splitlines():
            tokens = line.split()
            if len(tokens) == 2 and tokens[0].startswith(metric_prefix):
                try:
                    data[tokens[0][len(metric_prefix):]] = float(tokens[1])
                except ValueError:
                    raise SafetyError("invalid_metrics_numeric_value") from None
    needed = {"worker_healthy": 1, "scheduled_scan_overdue": 0,
              "job_stuck": 0, "ready": 1}
    if expect_enforcement:
        needed["enforcement_healthy"] = 1
    failures = ["metric_" + key + "_missing_or_unhealthy" for key, expected in needed.items()
                if key not in data or data[key] != expected]
    return {"healthy": not failures, "failed_checks": failures, "external_probe_attempted": True,
            "security_acceptance_verified": False}


def integration_drill(settings: Settings, destination_name: str, ticket: str, *,
                      send: bool = False, client_factory: Any = httpx.Client) -> dict[str, Any]:
    """Send only a synthetic, explicitly authorized delivery test.

    Success means the HTTP destination accepted the event. Actual Splunk
    indexing and human paging MUST be verified independently by the owner.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{4,79}", ticket):
        raise SafetyError("approved_change_or_incident_ticket_required")
    destination = next((item for item in settings.destinations if item.name == destination_name), None)
    if destination is None:
        raise SafetyError("configured_destination_not_found")
    if destination.kind == "splunk_hec" and not destination.url.endswith("/services/collector/event"):
        raise SafetyError("expected_splunk_hec_event_endpoint")
    identifier = str(uuid4())
    event = {"type": "operator_integration_drill", "id": identifier,
             "ticket": ticket, "target": settings.target(),
             "occurred_at": now().isoformat(), "synthetic": True,
             "notice": "No PAT creation, access mutation or real incident occurred"}
    result: dict[str, Any] = {"drill_id": identifier, "destination": destination_name,
                              "mode": "send" if send else "dry_run", "http_accepted": False,
                              "human_acknowledgement_verified": False,
                              "splunk_indexing_verified": False,
                              "cyber_condition_passed": False, "github_requests": 0}
    if not send:
        return result
    from patreaper.security import secret_file
    secret = secret_file(destination.secret_file)
    headers = {"Content-Type": "application/json", "X-PATReaper-Event-ID": identifier}
    if destination.kind == "signed_webhook":
        if len(secret) < 32:
            raise SafetyError("notification_hmac_key_too_short")
        timestamp = str(int(now().timestamp()))
        body = canonical(event)
        headers["X-PATReaper-Timestamp"] = timestamp
        headers["X-PATReaper-Signature"] = "sha256=" + hmac.new(
            secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    else:
        body = canonical({"event": event, "source": "patreaper-operator-drill",
                          "sourcetype": "patreaper:integration-test"})
        headers["Authorization"] = "Splunk " + secret.decode("utf-8")
    try:
        with client_factory(timeout=10, follow_redirects=False, verify=settings.ca_bundle_file or True) as client:
            response = client.post(destination.url, content=body, headers=headers)
            accepted = 200 <= response.status_code < 300
            if destination.kind == "splunk_hec":
                accepted = accepted and response.json().get("code") == 0
    except (httpx.HTTPError, ValueError) as exc:
        raise SafetyError("synthetic_integration_delivery_unconfirmed") from exc
    if not accepted:
        raise SafetyError("synthetic_integration_delivery_unconfirmed")
    result["http_accepted"] = True
    return result


def assemble_signatures(settings: Settings, document_path: Path, cyber_path: Path,
                        platform_path: Path, output: Path) -> dict[str, Any]:
    """Verify independent signatures before writing their combined approval set.

    Existing signatures must come from separately held keys; this command never
    signs documents and cannot turn a BLOCKED evidence record into a PASS.
    """
    from patreaper.security import verify
    if output.exists():
        raise SafetyError("signatures_output_already_exists")
    try:
        document = json.loads(document_path.read_text(encoding="utf-8"))
        cyber = json.loads(cyber_path.read_text(encoding="utf-8"))
        platform = json.loads(platform_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SafetyError("signature_inputs_unavailable_or_invalid") from exc
    if not isinstance(document, dict) or not isinstance(cyber, dict) or not isinstance(platform, dict):
        raise SafetyError("signature_inputs_invalid_schema")
    if (settings.trusted_approvers.get(cyber.get("key_id")) is None or
            settings.trusted_approvers[cyber["key_id"]].role != "cyber" or
            settings.trusted_approvers.get(platform.get("key_id")) is None or
            settings.trusted_approvers[platform["key_id"]].role != "platform"):
        raise SafetyError("signature_roles_or_key_ids_invalid")
    approvals = [cyber, platform]
    subjects = verify(document, approvals, settings)
    if document.get("target") != settings.target():
        raise SafetyError("signed_document_target_mismatch")
    output.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        file.write(json.dumps(approvals, indent=2, sort_keys=True) + "\n")
    return {"status": "signatures_verified_and_combined", "signers": len(subjects),
            "document_unchanged": True, "external_evidence_authenticated": False,
            "cyber_go_live_accepted": False, "github_requests": 0}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe engineering-to-Cyber handoff; no GitHub mutation")
    sub = parser.add_subparsers(dest="command", required=True)
    templates = sub.add_parser("prepare", help="Generate blocked external signoff and change-request forms")
    templates.add_argument("--output", type=Path, required=True)
    templates.add_argument("--config")
    preflight = sub.add_parser("check", help="Read-only local production configuration and optional DB checks")
    preflight.add_argument("--config", required=True)
    preflight.add_argument("--database", action="store_true")
    preflight.add_argument("--require-enforcement", action="store_true")
    evidence = sub.add_parser("evidence", help="Capture non-secret runtime evidence for independent review")
    evidence.add_argument("--config", required=True)
    evidence.add_argument("--output", required=True, type=Path)
    signatures = sub.add_parser("assemble-signatures", help="Verify Cyber + Platform signatures before bundling")
    signatures.add_argument("--config", required=True)
    signatures.add_argument("--document", required=True, type=Path)
    signatures.add_argument("--cyber", required=True, type=Path)
    signatures.add_argument("--platform", required=True, type=Path)
    signatures.add_argument("--output", required=True, type=Path)
    drill = sub.add_parser("drill", help="Explicit synthetic Splunk or notification-relay delivery test")
    drill.add_argument("--config", required=True)
    drill.add_argument("--destination", required=True)
    drill.add_argument("--ticket", required=True)
    drill.add_argument("--send", action="store_true", help="Contact configured endpoint; approved change required")
    probe = sub.add_parser("probe", help="Externally probe an HTTPS /metrics endpoint")
    probe.add_argument("--url", required=True)
    probe.add_argument("--ca-bundle")
    probe.add_argument("--expect-enforcement", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            settings = Settings.load(args.config) if args.config else None
            result = prepare(args.output, settings)
        elif args.command == "check":
            result = check(Settings.load(args.config), database=args.database,
                           require_enforcement=args.require_enforcement)
        elif args.command == "evidence":
            result = capture_evidence(Settings.load(args.config), args.output)
        elif args.command == "drill":
            result = integration_drill(Settings.load(args.config), args.destination, args.ticket, send=args.send)
        elif args.command == "assemble-signatures":
            result = assemble_signatures(Settings.load(args.config), args.document, args.cyber,
                                         args.platform, args.output)
        else:
            result = external_probe(args.url, expect_enforcement=args.expect_enforcement,
                                    ca_bundle=args.ca_bundle)
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.command == "check" and not result["ready_for_external_review"]:
            return 2
        if args.command == "probe" and not result["healthy"]:
            return 2
        return 0
    except Exception as exc:
        error = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        print(json.dumps({"status": "failed", "error": error}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
