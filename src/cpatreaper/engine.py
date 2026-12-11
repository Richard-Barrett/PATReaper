"""Reconciliation with durable intent, bounded blast radius and verified outcomes."""
from __future__ import annotations

from datetime import timedelta
import time
from typing import Any
from uuid import uuid4

from sqlalchemy import insert, select, update

from cpatreaper import schema as s
from cpatreaper.config import Settings
from cpatreaper.domain import BaselinePlan, Credential, SafetyError, digest, evaluate, now
from cpatreaper.github import Provider
from cpatreaper.release import require_release
from cpatreaper.security import secret_file, verify
from cpatreaper.store import Store


def mutation_gate(settings: Settings, store: Store) -> None:
    if not settings.mutations_enabled:
        raise SafetyError("mutations_disabled")
    if store.get_state("paused", False):
        raise SafetyError("enforcement_paused")
    if settings.mode != "demo":
        if not settings.destinations:
            raise SafetyError("notification_destinations_required")
        for destination in settings.destinations:
            if len(secret_file(destination.secret_file)) < 32:
                raise SafetyError("delivery_secret_too_short")
    status = store.status()
    if status["dead_notifications"] or status["oldest_notification_age_seconds"] > settings.notification_max_age_seconds:
        raise SafetyError("notification_delivery_not_healthy")
    require_release(settings)


def action_id(settings: Settings, credential: Credential) -> str:
    return digest([settings.target(), credential.identity()])


def baseline_plan(settings: Settings, store: Store, provider: Provider, requested_by: str,
                  ticket: str, evidence: str) -> dict[str, Any]:
    if settings.token_types != ("classic",):
        raise SafetyError("baseline_requires_classic_only_configuration")
    with store.lock("control"):
        _, policy_digest = store.policy()
        inventory = provider.inventory()
        created = now()
        plan = BaselinePlan(target=settings.target(), safety_binding=settings.safety_binding(), requested_by=requested_by, policy_digest=policy_digest,
            created_at=created, expires_at=created + timedelta(minutes=15), change_ticket=ticket,
            dependency_evidence=evidence, credentials=tuple(inventory))
        return plan.model_dump(mode="json")


def submit_baseline(settings: Settings, store: Store, document: dict[str, Any],
                    signatures: list[dict[str, str]], confirmation: str) -> str:
    if settings.token_types != ("classic",):
        raise SafetyError("baseline_requires_classic_only_configuration")
    plan = BaselinePlan.model_validate(document)
    verify(document, signatures, settings)
    if confirmation != settings.environment or plan.target != settings.target():
        raise SafetyError("baseline_target_confirmation_mismatch")
    if not plan.created_at <= now() < plan.expires_at:
        raise SafetyError("baseline_plan_expired")
    mutation_gate(settings, store)
    return store.enqueue("baseline", {"document": document, "signatures": signatures},
                         dedupe_key=digest(["baseline", document]))


def scan(settings: Settings, store: Store, provider: Provider, enforce: bool = False,
         baseline: dict[str, Any] | None = None,
         signatures: list[dict[str, str]] | None = None) -> dict[str, Any]:
    with store.lock("control"):
        store.check_target()
        identifier = str(uuid4())
        mode = "baseline" if baseline else "enforce" if enforce else "dry_run"
        with store.transaction() as tx:
            tx.execute(insert(s.runs).values(id=identifier, started_at=now().isoformat(), status="running", mode=mode, summary={}))
        try:
            policy, policy_digest = store.policy()
            if baseline and settings.token_types != ("classic",):
                raise SafetyError("baseline_requires_classic_only_configuration")
            if baseline and not enforce:
                raise SafetyError("baseline_requires_explicit_enforcement")
            if enforce:
                mutation_gate(settings, store)
            started = now()
            execution_started = started
            inventory = provider.inventory()
            plan = None
            if baseline:
                plan = BaselinePlan.model_validate(baseline)
                verify(baseline, signatures or [], settings)
                if plan.target != settings.target() or plan.policy_digest != policy_digest or plan.safety_binding != settings.safety_binding():
                    raise SafetyError("baseline_binding_changed")
                if not plan.created_at <= now() < plan.expires_at:
                    raise SafetyError("baseline_plan_expired")
                expected = {item.identity(): item.model_dump(mode="json") for item in plan.credentials}
                actual = {item.identity(): item.model_dump(mode="json") for item in inventory}
                if expected != actual:
                    raise SafetyError("baseline_inventory_changed_reapproval_required")
            with store.engine.connect() as tx:
                finding_rows = tx.execute(select(s.findings).where(s.findings.c.target == settings.target())).mappings().all()
                old_actions = [dict(row) for row in tx.execute(select(s.actions).where(s.actions.c.state.in_(
                    ["dispatching", "uncertain", "verification_pending"]))).mappings()]
            compromised = {(row["token_type"], row["owner_id"], row["token_id"]) for row in finding_rows}
            decisions = [(item, evaluate(item, policy, now(), inventory,
                compromised=(item.token_type, item.owner_id, item.token_id) in compromised,
                protected=settings.is_protected(item.token_id, item.token_type), baseline=bool(baseline))) for item in inventory]
            candidates = [(item, decision) for item, decision in decisions if decision.action == "revoke"]
            holds = sum(decision.action == "hold" for _, decision in decisions)
            with store.transaction() as tx:
                for item, decision in decisions:
                    tx.execute(insert(s.snapshots).values(run_id=identifier, credential=item.model_dump(mode="json"),
                                                         decision=decision.model_dump(mode="json")))
                store.audit(tx, "inventory_evaluated", {"run_id": identifier, "count": len(inventory),
                    "unique_pat_count": len({(item.token_type, item.token_id) for item in inventory}), "candidates": len(candidates),
                    "holds": holds, "policy_digest": policy_digest, "mode": mode}, notify=False)
            summary: dict[str, Any] = {"run_id": identifier, "mode": mode, "inventory_count": len(inventory),
                "candidate_count": len(candidates), "hold_count": holds, "mutations": 0,
                "policy_digest": policy_digest, "status": "degraded" if holds else "complete"}
            if enforce:
                cap = settings.max_baseline_revocations if baseline else settings.max_revocations
                if len(candidates) > cap or (not baseline and candidates and
                    len(candidates) / max(len(inventory), 1) > settings.max_revocation_fraction):
                    raise SafetyError("revocation_budget_exceeded")
                if (now() - started).total_seconds() > settings.max_inventory_age_seconds:
                    raise SafetyError("inventory_too_old")
                # Recover only within the same configured scope, using complete fresh observation.
                visible_ids = {item.identity() for item in inventory}
                organizations = {org.slug.lower() for org in settings.organizations} | {settings.enterprise.lower()}
                for previous in old_actions:
                    original = Credential.model_validate(previous["credential"])
                    if original.organization.lower() in organizations and original.identity() not in visible_ids:
                        store.action_state(previous["id"], "confirmed_absent")
                attempted: list[tuple[Credential, str | None]] = []
                for item, decision in candidates:
                    policy.validate_target(settings.target(), now())
                    if store.get_state("paused", False):
                        raise SafetyError("enforcement_paused")
                    if (now() - execution_started).total_seconds() > settings.max_execution_seconds:
                        raise SafetyError("execution_window_exceeded")
                    if (now() - started).total_seconds() > settings.max_inventory_age_seconds:
                        if not baseline:
                            raise SafetyError("inventory_too_old_during_execution")
                        refreshed = provider.inventory()
                        original_map = {entry.identity(): entry.model_dump(mode="json") for entry in inventory}
                        if any(entry.identity() not in original_map or entry.model_dump(mode="json") != original_map[entry.identity()]
                               for entry in refreshed):
                            raise SafetyError("baseline_inventory_drift_during_execution")
                        started = now()
                    latest = evaluate(item, policy, now(), inventory,
                        compromised=(item.token_type, item.owner_id, item.token_id) in compromised,
                        protected=settings.is_protected(item.token_id, item.token_type), baseline=bool(baseline))
                    if latest.action != "revoke":
                        continue
                    key = action_id(settings, item)
                    previous = store.action(key)
                    if previous and previous["state"] == "confirmed_absent":
                        raise SafetyError("previously_removed_credential_reappeared")
                    if previous and previous["state"] in {"dispatching", "uncertain", "verification_pending"}:
                        # A prior write may already have reached GitHub. If a fresh
                        # inventory still shows access, do NOT send a second write:
                        # provider consistency delays and transport errors make the
                        # previous outcome unknowable. Preserve the action journal
                        # for review and independently verified reconciliation.
                        summary["status"] = "verification_pending"
                        summary["unresolved_retained"] = summary.get("unresolved_retained", 0) + 1
                        continue
                    if previous:
                        raise SafetyError("unexpected_prior_action_state")
                    if not previous:
                        with store.transaction() as tx:
                            timestamp = now().isoformat()
                            tx.execute(insert(s.actions).values(id=key, run_id=identifier, state="dispatching",
                                credential=item.model_dump(mode="json"), reason=decision.reason,
                                created_at=timestamp, updated_at=timestamp))
                            store.audit(tx, "action_intent", {"action_id": key, "run_id": identifier,
                                "credential": item.model_dump(mode="json"), "reason": decision.reason}, notify=False)
                    try:
                        request_id = provider.revoke(item)
                    except Exception:
                        store.action_state(key, "uncertain")
                        raise
                    store.action_state(key, "verification_pending", request_id)
                    attempted.append((item, request_id))
                    summary["mutations"] += 1
                    if settings.mode != "demo":
                        time.sleep(settings.mutation_interval_seconds)
                if attempted:
                    after = provider.inventory()
                    remaining = {item.identity() for item in after}
                    for item, request_id in attempted:
                        if item.identity() in remaining:
                            summary["status"] = "verification_pending"
                        else:
                            store.action_state(action_id(settings, item), "confirmed_absent", request_id)
                    if baseline and remaining - visible_ids:
                        summary["status"] = "baseline_new_credentials_observed"
                # Unresolved older actions are not hidden by an otherwise clean run.
                with store.engine.connect() as tx:
                    unresolved = tx.execute(select(s.actions.c.id).where(s.actions.c.state.in_(
                        ["dispatching", "uncertain", "verification_pending"]))).first()
                if unresolved and summary["status"] == "complete":
                    summary["status"] = "verification_pending"
            with store.transaction() as tx:
                tx.execute(update(s.runs).where(s.runs.c.id == identifier).values(
                    status=summary["status"], finished_at=now().isoformat(), summary=summary))
                store.audit(tx, "scan_finished", summary, notify=True)
            return summary
        except Exception as exc:
            error = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
            with store.transaction() as tx:
                tx.execute(update(s.runs).where(s.runs.c.id == identifier).values(status="failed", finished_at=now().isoformat(),
                    summary={"error": error, "run_id": identifier}))
                store.audit(tx, "scan_failed", {"run_id": identifier, "error": error})
            if isinstance(exc, SafetyError):
                raise
            raise SafetyError("scan_failed_" + type(exc).__name__) from exc
