"""Durable jobs, policy snapshots, action journal and transactional audit/outbox."""
from __future__ import annotations

import fcntl
import hashlib
import json
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, func, insert, select, text, update
from sqlalchemy.engine import Connection

from cpatreaper import schema as s
from cpatreaper.config import Settings
from cpatreaper.domain import Policy, SafetyError, digest, instant, now
from cpatreaper.lifecycle import RotationObligation, reminder_stage
from cpatreaper.security import reject_secrets, verify


class Store:
    def __init__(self, settings: Settings, url: str | None = None):
        self.settings = settings
        self.url = url or settings.database_url()
        self.engine = create_engine(self.url, pool_pre_ping=True, echo=False,
                                    connect_args={"timeout": 30} if self.url.startswith("sqlite") else {})
        if self.engine.dialect.name not in {"sqlite", "postgresql"}:
            raise SafetyError("unsupported_database")
        if self.engine.dialect.name == "sqlite":
            if settings.deployment != "lab":
                raise SafetyError("sqlite_is_development_only")

            @event.listens_for(self.engine, "connect")
            def configure_sqlite(connection: Any, _: Any) -> None:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=30000")

    def close(self) -> None:
        self.engine.dispose()

    def migrate(self) -> None:
        cfg = Config()
        cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
        with self.lock("migration"), self.engine.begin() as connection:
            cfg.attributes["connection"] = connection
            command.upgrade(cfg, "head")
        with self.transaction() as connection:
            row = connection.execute(select(s.state.c.value).where(s.state.c.key == "target")).scalar()
            if row is not None and row != self.settings.target():
                raise SafetyError("database_belongs_to_other_target")
            if row is None:
                connection.execute(insert(s.state).values(key="target", value=self.settings.target()))

    def check_target(self) -> None:
        with self.engine.connect() as connection:
            row = connection.execute(select(s.state.c.value).where(s.state.c.key == "target")).scalar()
        if row != self.settings.target():
            raise SafetyError("database_target_not_initialized_or_mismatched")

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        with self.engine.connect() as connection:
            if self.engine.dialect.name == "sqlite":
                connection.exec_driver_sql("BEGIN IMMEDIATE")
            else:
                connection.begin()
                connection.execute(text("SELECT pg_advisory_xact_lock(7418831)"))
            try:
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    @contextmanager
    def lock(self, name: str) -> Iterator[None]:
        key = int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big")
        if self.engine.dialect.name == "postgresql":
            with self.engine.connect() as connection:
                held = connection.execute(text("SELECT pg_try_advisory_lock(:key)"), {"key": key}).scalar()
                connection.commit()
                if not held:
                    raise SafetyError("another_operation_holds_lock")
                try:
                    yield
                finally:
                    connection.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})
                    connection.commit()
        else:
            filename = hashlib.sha256((self.url + name).encode()).hexdigest() + ".lock"
            path = Path(tempfile.gettempdir()) / ("cpatreaper-" + filename)
            with path.open("a+") as handle:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise SafetyError("another_operation_holds_lock") from exc
                try:
                    yield
                finally:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def audit(self, tx: Connection, kind: str, payload: dict[str, Any], notify: bool = True) -> str:
        reject_secrets(payload)
        event_id = str(uuid4())
        timestamp = now().isoformat()
        document = {"id": event_id, "timestamp": timestamp, "type": kind,
                    "environment": self.settings.environment, "target": self.settings.target(), "payload": payload}
        previous = tx.execute(select(s.events.c.digest).order_by(s.events.c.seq.desc()).limit(1)).scalar() or "0" * 64
        tx.execute(insert(s.events).values(id=event_id, document=document, previous_hash=previous,
                                         digest=digest([previous, document])))
        if notify:
            for destination in self.settings.destinations:
                tx.execute(insert(s.outbox).values(id=digest([event_id, destination.name]), event_id=event_id,
                    destination=destination.name, payload=document, state="pending", attempts=0,
                    created_at=timestamp, available_at=timestamp))
        return event_id

    def audit_export(self) -> list[dict[str, Any]]:
        previous = "0" * 64
        result = []
        with self.engine.connect() as connection:
            for row in connection.execute(select(s.events).order_by(s.events.c.seq)).mappings():
                if row["previous_hash"] != previous or row["digest"] != digest([previous, row["document"]]):
                    raise SafetyError("audit_chain_invalid")
                result.append(dict(row))
                previous = row["digest"]
        return result

    def import_policy(self, document: dict[str, Any], signatures: list[dict[str, str]]) -> str:
        policy = Policy.model_validate(document)
        policy.validate_target(self.settings.target(), now())
        allowed = {org.slug.lower() for org in self.settings.organizations}
        if self.settings.mode in {"ghes", "demo"}:
            allowed.add(self.settings.enterprise.lower())
        if any(grant.organization.lower() not in allowed for grant in policy.exceptions):
            raise SafetyError("exception_organization_outside_target")
        approvers = verify(document, signatures, self.settings)
        sha = digest(document)
        self.check_target()
        with self.lock("control"), self.transaction() as tx:
            latest = tx.execute(select(s.policies).order_by(s.policies.c.version.desc()).limit(1)).mappings().first()
            if latest and latest["digest"] == sha:
                return sha
            if latest and latest["version"] >= policy.version:
                raise SafetyError("policy_version_must_increase")
            tx.execute(insert(s.policies).values(version=policy.version, digest=sha, document=document,
                                               signatures=signatures, created_at=now().isoformat()))
            self.audit(tx, "policy_activated", {"version": policy.version, "digest": sha, "approvers": approvers})
        return sha

    def policy(self) -> tuple[Policy, str]:
        self.check_target()
        with self.engine.connect() as tx:
            row = tx.execute(select(s.policies).order_by(s.policies.c.version.desc()).limit(1)).mappings().first()
        if row is None:
            raise SafetyError("no_approved_policy")
        if digest(row["document"]) != row["digest"]:
            raise SafetyError("policy_integrity_failure")
        verify(row["document"], row["signatures"], self.settings)
        policy = Policy.model_validate(row["document"])
        policy.validate_target(self.settings.target(), now())
        return policy, row["digest"]

    def get_state(self, key: str, default: Any = None) -> Any:
        with self.engine.connect() as tx:
            value = tx.execute(select(s.state.c.value).where(s.state.c.key == key)).scalar()
        return value if value is not None else default

    def set_state(self, key: str, value: Any, subject: str) -> None:
        with self.transaction() as tx:
            existing = tx.execute(select(s.state.c.key).where(s.state.c.key == key)).first()
            if existing:
                tx.execute(update(s.state).where(s.state.c.key == key).values(value=value))
            else:
                tx.execute(insert(s.state).values(key=key, value=value))
            self.audit(tx, "state_changed", {"key": key, "value": value, "subject": subject})

    def _set_operational_state(self, key: str, value: Any) -> None:
        """Update non-policy liveness metadata without flooding the audit outbox.

        The independent monitor sees the age grow when the worker disappears.
        This is never used to authorize a mutation or override a failed scan.
        """
        if key not in {"worker_heartbeat_at", "scheduler_last_bucket", "scheduler_last_enqueued_at"}:
            raise SafetyError("operational_state_key_not_allowed")
        with self.transaction() as tx:
            existing = tx.execute(select(s.state.c.key).where(s.state.c.key == key)).first()
            if existing:
                tx.execute(update(s.state).where(s.state.c.key == key).values(value=value))
            else:
                tx.execute(insert(s.state).values(key=key, value=value))

    def heartbeat_worker(self) -> None:
        self._set_operational_state("worker_heartbeat_at", now().isoformat())

    def record_scheduled_scan(self, bucket: int) -> None:
        """Track successful enqueue, not completion; the job/run state is separate."""
        self._set_operational_state("scheduler_last_bucket", bucket)
        self._set_operational_state("scheduler_last_enqueued_at", now().isoformat())

    def enqueue(self, kind: str, payload: dict[str, Any], dedupe_key: str | None = None) -> str:
        reject_secrets(payload)
        identifier = str(uuid4())
        dedupe_key = dedupe_key or digest([kind, identifier])
        with self.transaction() as tx:
            previous = tx.execute(select(s.jobs.c.id).where(s.jobs.c.dedupe_key == dedupe_key)).scalar()
            if previous:
                return str(previous)
            timestamp = now().isoformat()
            tx.execute(insert(s.jobs).values(id=identifier, kind=kind, payload=payload, state="queued",
                dedupe_key=dedupe_key, created_at=timestamp, updated_at=timestamp))
            self.audit(tx, "job_queued", {"job_id": identifier, "kind": kind}, notify=False)
        return identifier

    def recover_jobs(self) -> None:
        """Call only while holding the worker lock. Baselines require fresh review."""
        with self.transaction() as tx:
            for job in tx.execute(select(s.jobs).where(s.jobs.c.state == "running")).mappings():
                new_state = "failed" if job["kind"] == "baseline" else "queued"
                tx.execute(update(s.jobs).where(s.jobs.c.id == job["id"]).values(state=new_state,
                    updated_at=now().isoformat(), result={"reason": "worker_interrupted"}))
                self.audit(tx, "interrupted_job_reconciled", {"job_id": job["id"], "state": new_state})

    def claim_job(self) -> dict[str, Any] | None:
        with self.transaction() as tx:
            row = tx.execute(select(s.jobs).where(s.jobs.c.state == "queued")
                             .order_by(s.jobs.c.created_at).limit(1)).mappings().first()
            if row is None:
                return None
            tx.execute(update(s.jobs).where(s.jobs.c.id == row["id"]).values(state="running", updated_at=now().isoformat()))
            return dict(row)

    def finish_job(self, job_id: str, state: str, result: dict[str, Any]) -> None:
        with self.transaction() as tx:
            tx.execute(update(s.jobs).where(s.jobs.c.id == job_id).values(state=state, result=result, updated_at=now().isoformat()))
            self.audit(tx, "job_" + state, {"job_id": job_id, "result": result}, notify=state != "completed")

    def action(self, identifier: str) -> dict[str, Any] | None:
        with self.engine.connect() as tx:
            row = tx.execute(select(s.actions).where(s.actions.c.id == identifier)).mappings().first()
            return dict(row) if row else None

    def action_state(self, identifier: str, state: str, request_id: str | None = None) -> None:
        with self.transaction() as tx:
            row = tx.execute(select(s.actions).where(s.actions.c.id == identifier)).mappings().one()
            tx.execute(update(s.actions).where(s.actions.c.id == identifier).values(
                state=state, request_id=request_id, updated_at=now().isoformat()))
            self.audit(tx, "action_" + state, {"action_id": identifier, "run_id": row["run_id"],
                "credential": row["credential"], "reason": row["reason"], "provider_request_id": request_id})

    def register_rotation(self, document: dict[str, Any], registered_by: str) -> str:
        """Register externally issued credentials by ID/approved reference, never token value."""
        item = RotationObligation.model_validate(document)
        if item.issued_at > now() + timedelta(minutes=5):
            raise SafetyError("rotation_issuance_must_be_confirmed")
        self.check_target()
        reject_secrets(document)
        with self.transaction() as tx:
            if tx.execute(select(s.rotation_obligations.c.id).where(
                    s.rotation_obligations.c.id == item.id)).scalar():
                raise SafetyError("rotation_record_already_registered")
            timestamp = now().isoformat()
            tx.execute(insert(s.rotation_obligations).values(
                **item.model_dump(mode="json"), registered_by=registered_by,
                status="active", last_notice_stage=0, created_at=timestamp, updated_at=timestamp))
            self.audit(tx, "rotation_registered", {"id": item.id, "purpose": item.purpose,
                "owner_subject": item.owner_subject, "due_at": item.due_at.isoformat(),
                "change_ticket": item.change_ticket}, notify=True)
        return item.id

    def submit_rotation_evidence(self, identifier: str, submitted_by: str, evidence: str) -> None:
        if not 12 <= len(evidence) <= 1000 or evidence.strip().upper() in {"TBD", "REPLACE", "REPLACE-ME", "UNKNOWN"}:
            raise SafetyError("rotation_evidence_reference_required")
        reject_secrets({"evidence": evidence})
        with self.transaction() as tx:
            row = tx.execute(select(s.rotation_obligations).where(
                s.rotation_obligations.c.id == identifier)).mappings().first()
            if row is None or row["status"] != "active":
                raise SafetyError("rotation_not_active_or_not_found")
            tx.execute(update(s.rotation_obligations).where(
                s.rotation_obligations.c.id == identifier).values(status="pending_review",
                    evidence_by=submitted_by, evidence=evidence, updated_at=now().isoformat()))
            self.audit(tx, "rotation_evidence_submitted", {"id": identifier,
                "submitted_by": submitted_by, "evidence": evidence}, notify=True)

    def verify_rotation(self, identifier: str, reviewer: str) -> None:
        with self.transaction() as tx:
            row = tx.execute(select(s.rotation_obligations).where(
                s.rotation_obligations.c.id == identifier)).mappings().first()
            if row is None or row["status"] != "pending_review":
                raise SafetyError("rotation_evidence_not_submitted")
            if reviewer.strip().casefold() in {
                    str(value).strip().casefold() for value in
                    (row["registered_by"], row["evidence_by"], row["owner_subject"])}:
                raise SafetyError("independent_rotation_reviewer_required")
            tx.execute(update(s.rotation_obligations).where(
                s.rotation_obligations.c.id == identifier).values(status="verified",
                    reviewer=reviewer, verified_at=now().isoformat(), updated_at=now().isoformat()))
            self.audit(tx, "rotation_verified_by_cyber", {"id": identifier,
                "reviewer": reviewer, "evidence": row["evidence"], "due_at": row["due_at"]},
                notify=True)

    def notify_rotation_deadlines(self) -> int:
        """Publish one non-secret alert per deadline stage; safely deduplicate across restarts."""
        published = 0
        with self.transaction() as tx:
            rows = tx.execute(select(s.rotation_obligations).where(
                s.rotation_obligations.c.status != "verified")).mappings().all()
            for row in rows:
                remaining = (instant(row["due_at"]) - now()).total_seconds()
                stage = reminder_stage(remaining)
                if stage <= row["last_notice_stage"]:
                    continue
                tx.execute(update(s.rotation_obligations).where(
                    s.rotation_obligations.c.id == row["id"]).values(
                        last_notice_stage=stage, updated_at=now().isoformat()))
                self.audit(tx, "rotation_overdue" if stage == 5 else "rotation_deadline_approaching",
                    {"id": row["id"], "owner_subject": row["owner_subject"],
                    "change_ticket": row["change_ticket"], "purpose": row["purpose"],
                    "due_at": row["due_at"], "days_remaining": round(remaining / 86400, 2),
                    "status": row["status"]}, notify=True)
                published += 1
        return published

    def status(self) -> dict[str, Any]:
        self.check_target()
        with self.engine.connect() as tx:
            last = tx.execute(select(s.runs).order_by(s.runs.c.started_at.desc()).limit(1)).mappings().first()
            last_enforce = tx.execute(select(s.runs).where(s.runs.c.mode == "enforce", s.runs.c.status == "complete")
                                     .order_by(s.runs.c.started_at.desc()).limit(1)).mappings().first()
            rotations_overdue = tx.execute(select(func.count()).select_from(s.rotation_obligations).where(
                s.rotation_obligations.c.status != "verified",
                s.rotation_obligations.c.due_at <= now().isoformat())).scalar_one()
            rotations_pending = tx.execute(select(func.count()).select_from(s.rotation_obligations).where(
                s.rotation_obligations.c.status == "pending_review")).scalar_one()
            unresolved = tx.execute(select(func.count()).select_from(s.actions).where(
                s.actions.c.state.in_(["dispatching", "uncertain", "verification_pending"]))).scalar_one()
            pending = tx.execute(select(func.count()).select_from(s.outbox).where(s.outbox.c.state == "pending")).scalar_one()
            dead = tx.execute(select(func.count()).select_from(s.outbox).where(s.outbox.c.state == "dead")).scalar_one()
            oldest = tx.execute(select(func.min(s.outbox.c.created_at)).where(s.outbox.c.state == "pending")).scalar()
            running_since = tx.execute(select(func.min(s.jobs.c.updated_at)).where(s.jobs.c.state == "running")).scalar()
            ops = {row["key"]: row["value"] for row in tx.execute(select(s.state).where(
                s.state.c.key.in_(["worker_heartbeat_at", "scheduler_last_bucket",
                                  "scheduler_last_enqueued_at", "paused"]))).mappings()}
        at = now()
        age = (at - instant(last["finished_at"])).total_seconds() if last and last["finished_at"] else None
        enforcement_age = (at - instant(last_enforce["finished_at"])).total_seconds() if last_enforce else None
        worker_age = (at - instant(ops["worker_heartbeat_at"])).total_seconds() if ops.get("worker_heartbeat_at") else None
        schedule_age = (at - instant(ops["scheduler_last_enqueued_at"])).total_seconds() if ops.get("scheduler_last_enqueued_at") else None
        running_age = (at - instant(running_since)).total_seconds() if running_since else None
        interval = self.settings.scan_interval_seconds
        bucket = int((at.timestamp() - self.settings.schedule_offset_seconds) // interval)
        due_at = bucket * interval + self.settings.schedule_offset_seconds
        current_bucket_missed = ops.get("scheduler_last_bucket") != bucket
        scheduled_scan_overdue = bool(current_bucket_missed and
                                      at.timestamp() - due_at > self.settings.scheduled_scan_grace_seconds)
        worker_healthy = worker_age is not None and 0 <= worker_age <= self.settings.heartbeat_timeout_seconds
        job_stuck = running_age is not None and running_age > self.settings.max_execution_seconds
        enforcement_overdue = (enforcement_age is None or enforcement_age < 0 or enforcement_age >
            interval + self.settings.max_execution_seconds + self.settings.scheduled_scan_grace_seconds)
        # A failed latest run is not masked by a previous successful one.
        healthy = bool(last and last["status"] == "complete" and age is not None
                       and 0 <= age <= interval + self.settings.max_execution_seconds
                       + self.settings.scheduled_scan_grace_seconds and not unresolved)
        try:
            self.policy()
        except Exception:
            healthy = False
        paused = bool(ops.get("paused", False))
        backlog_age = (at - instant(oldest)).total_seconds() if oldest else 0.0
        if dead or backlog_age > self.settings.notification_max_age_seconds or paused or job_stuck or rotations_overdue:
            healthy = False
        if self.settings.deployment == "production" and (
                not worker_healthy or scheduled_scan_overdue or enforcement_overdue):
            healthy = False
        enforcement_healthy = bool(healthy and self.settings.mutations_enabled and
                                   last_enforce is not None and not enforcement_overdue)
        return {"ready": healthy, "paused": paused, "mode": self.settings.mode,
                "mutations_enabled": self.settings.mutations_enabled,
                "enforcement_healthy": enforcement_healthy,
                "last_scan_age_seconds": age, "last_enforcement_age_seconds": enforcement_age,
                "last_run_status": last["status"] if last else "never_run",
                "pending_notifications": pending, "dead_notifications": dead,
                "oldest_notification_age_seconds": backlog_age, "unresolved_actions": unresolved,
                "worker_heartbeat_age_seconds": worker_age, "worker_healthy": worker_healthy,
                "last_scheduled_enqueue_age_seconds": schedule_age,
                "scheduled_scan_overdue": scheduled_scan_overdue,
                "enforcement_overdue": enforcement_overdue,
                "running_job_age_seconds": running_age, "job_stuck": job_stuck,
                "rotation_overdue_count": rotations_overdue, "rotation_pending_review_count": rotations_pending,
                "scan_interval_seconds": interval,
                "schedule_offset_seconds": self.settings.schedule_offset_seconds}

    def recent(self, table: str, limit: int = 100) -> list[dict[str, Any]]:
        allowed = {"runs": (s.runs, s.runs.c.started_at), "jobs": (s.jobs, s.jobs.c.created_at),
                   "actions": (s.actions, s.actions.c.created_at), "events": (s.events, s.events.c.seq),
                   "rotations": (s.rotation_obligations, s.rotation_obligations.c.created_at)}
        if table not in allowed or not 1 <= limit <= 500:
            raise SafetyError("invalid_listing")
        target, ordering = allowed[table]
        with self.engine.connect() as tx:
            return [dict(row) for row in tx.execute(select(target).order_by(ordering.desc()).limit(limit)).mappings()]

    def export_jsonl(self, path: Path) -> None:
        rows = self.audit_export()
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
