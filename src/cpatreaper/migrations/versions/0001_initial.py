"""Initial immutable schema, revision 0001."""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table("actions",
        sa.Column("id", sa.String(64), primary_key=True, nullable=False),
        sa.Column("run_id", sa.String(36), primary_key=False, nullable=False),
        sa.Column("state", sa.String(), primary_key=False, nullable=False),
        sa.Column("credential", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("reason", sa.String(), primary_key=False, nullable=False),
        sa.Column("request_id", sa.String(), primary_key=False, nullable=True),
        sa.Column("created_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("updated_at", sa.String(), primary_key=False, nullable=False),
    )
    op.create_table("events",
        sa.Column("seq", sa.Integer(), primary_key=True, nullable=False, autoincrement=True),
        sa.Column("id", sa.String(36), primary_key=False, nullable=False, unique=True),
        sa.Column("document", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("previous_hash", sa.String(64), primary_key=False, nullable=False),
        sa.Column("digest", sa.String(64), primary_key=False, nullable=False),
    )
    op.create_table("findings",
        sa.Column("id", sa.String(128), primary_key=True, nullable=False),
        sa.Column("owner_id", sa.BigInteger(), primary_key=False, nullable=False),
        sa.Column("token_id", sa.BigInteger(), primary_key=False, nullable=False),
        sa.Column("target", sa.String(64), primary_key=False, nullable=False),
        sa.Column("source", sa.String(), primary_key=False, nullable=False),
        sa.Column("received_at", sa.String(), primary_key=False, nullable=False),
    )
    op.create_table("jobs",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("dedupe_key", sa.String(64), primary_key=False, nullable=False, unique=True),
        sa.Column("kind", sa.String(), primary_key=False, nullable=False),
        sa.Column("payload", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("state", sa.String(), primary_key=False, nullable=False),
        sa.Column("created_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("updated_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("result", sa.JSON(), primary_key=False, nullable=True),
    )
    op.create_table("outbox",
        sa.Column("id", sa.String(64), primary_key=True, nullable=False),
        sa.Column("event_id", sa.String(36), primary_key=False, nullable=False),
        sa.Column("destination", sa.String(), primary_key=False, nullable=False),
        sa.Column("payload", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("state", sa.String(), primary_key=False, nullable=False),
        sa.Column("attempts", sa.Integer(), primary_key=False, nullable=False),
        sa.Column("created_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("available_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("last_error", sa.String(), primary_key=False, nullable=True),
        sa.Column("delivered_at", sa.String(), primary_key=False, nullable=True),
    )
    op.create_table("policies",
        sa.Column("version", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("digest", sa.String(64), primary_key=False, nullable=False, unique=True),
        sa.Column("document", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("signatures", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("created_at", sa.String(), primary_key=False, nullable=False),
    )
    op.create_table("runs",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("started_at", sa.String(), primary_key=False, nullable=False),
        sa.Column("finished_at", sa.String(), primary_key=False, nullable=True),
        sa.Column("status", sa.String(), primary_key=False, nullable=False),
        sa.Column("mode", sa.String(), primary_key=False, nullable=False),
        sa.Column("summary", sa.JSON(), primary_key=False, nullable=False),
    )
    op.create_table("snapshots",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False, autoincrement=True),
        sa.Column("run_id", sa.String(36), primary_key=False, nullable=False),
        sa.Column("credential", sa.JSON(), primary_key=False, nullable=False),
        sa.Column("decision", sa.JSON(), primary_key=False, nullable=False),
    )
    op.create_table("state",
        sa.Column("key", sa.String(), primary_key=True, nullable=False),
        sa.Column("value", sa.JSON(), primary_key=False, nullable=False),
    )
    op.create_table("webhooks",
        sa.Column("id", sa.String(128), primary_key=True, nullable=False),
        sa.Column("digest", sa.String(64), primary_key=False, nullable=False),
        sa.Column("event_type", sa.String(), primary_key=False, nullable=False),
        sa.Column("received_at", sa.String(), primary_key=False, nullable=False),
    )

def downgrade() -> None:
    op.drop_table("webhooks")
    op.drop_table("state")
    op.drop_table("snapshots")
    op.drop_table("runs")
    op.drop_table("policies")
    op.drop_table("outbox")
    op.drop_table("jobs")
    op.drop_table("findings")
    op.drop_table("events")
    op.drop_table("actions")
