"""Runtime schema. Alembic has an independently frozen initial migration."""
from sqlalchemy import BigInteger, Column, Integer, JSON, MetaData, String, Table

metadata = MetaData()
policies = Table("policies", metadata,
    Column("version", Integer, primary_key=True), Column("digest", String(64), nullable=False, unique=True),
    Column("document", JSON, nullable=False), Column("signatures", JSON, nullable=False),
    Column("created_at", String, nullable=False))
runs = Table("runs", metadata,
    Column("id", String(36), primary_key=True), Column("started_at", String, nullable=False),
    Column("finished_at", String), Column("status", String, nullable=False),
    Column("mode", String, nullable=False), Column("summary", JSON, nullable=False))
actions = Table("actions", metadata,
    Column("id", String(64), primary_key=True), Column("run_id", String(36), nullable=False),
    Column("state", String, nullable=False), Column("credential", JSON, nullable=False),
    Column("reason", String, nullable=False), Column("request_id", String),
    Column("created_at", String, nullable=False), Column("updated_at", String, nullable=False))
snapshots = Table("snapshots", metadata,
    Column("id", Integer, primary_key=True, autoincrement=True), Column("run_id", String(36), nullable=False),
    Column("credential", JSON, nullable=False), Column("decision", JSON, nullable=False))
events = Table("events", metadata,
    Column("seq", Integer, primary_key=True, autoincrement=True), Column("id", String(36), unique=True, nullable=False),
    Column("document", JSON, nullable=False), Column("previous_hash", String(64), nullable=False),
    Column("digest", String(64), nullable=False))
outbox = Table("outbox", metadata,
    Column("id", String(64), primary_key=True), Column("event_id", String(36), nullable=False),
    Column("destination", String, nullable=False), Column("payload", JSON, nullable=False),
    Column("state", String, nullable=False), Column("attempts", Integer, nullable=False),
    Column("created_at", String, nullable=False), Column("available_at", String, nullable=False),
    Column("last_error", String), Column("delivered_at", String))
state = Table("state", metadata, Column("key", String, primary_key=True), Column("value", JSON, nullable=False))
jobs = Table("jobs", metadata,
    Column("id", String(36), primary_key=True), Column("dedupe_key", String(64), nullable=False, unique=True),
    Column("kind", String, nullable=False), Column("payload", JSON, nullable=False),
    Column("state", String, nullable=False), Column("created_at", String, nullable=False),
    Column("updated_at", String, nullable=False), Column("result", JSON))
webhooks = Table("webhooks", metadata,
    Column("id", String(128), primary_key=True), Column("digest", String(64), nullable=False),
    Column("event_type", String, nullable=False), Column("received_at", String, nullable=False))
findings = Table("findings", metadata,
    Column("id", String(128), primary_key=True), Column("owner_id", BigInteger, nullable=False),
    Column("token_id", BigInteger, nullable=False), Column("token_type", String(32), nullable=False),
    Column("target", String(64), nullable=False),
    Column("source", String, nullable=False), Column("received_at", String, nullable=False))
rotation_obligations = Table("rotation_obligations", metadata,
    Column("id", String(80), primary_key=True),
    Column("token_reference", String(100), nullable=False),
    Column("token_type", String(32), nullable=False),
    Column("purpose", String(32), nullable=False),
    Column("owner_subject", String(200), nullable=False),
    Column("change_ticket", String(200), nullable=False),
    Column("issued_at", String, nullable=False),
    Column("due_at", String, nullable=False),
    Column("registered_by", String(200), nullable=False),
    Column("evidence_by", String(200)),
    Column("evidence", String(1000)),
    Column("reviewer", String(200)),
    Column("verified_at", String),
    Column("status", String(32), nullable=False),
    Column("last_notice_stage", Integer, nullable=False),
    Column("created_at", String, nullable=False),
    Column("updated_at", String, nullable=False))
