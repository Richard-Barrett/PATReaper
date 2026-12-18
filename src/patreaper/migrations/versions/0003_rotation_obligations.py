"""Create durable, independently reviewable 90-day credential lifecycle records."""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("rotation_obligations",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("token_reference", sa.String(100), nullable=False),
        sa.Column("token_type", sa.String(32), nullable=False),
        sa.Column("purpose", sa.String(32), nullable=False),
        sa.Column("owner_subject", sa.String(200), nullable=False),
        sa.Column("change_ticket", sa.String(200), nullable=False),
        sa.Column("issued_at", sa.String(), nullable=False),
        sa.Column("due_at", sa.String(), nullable=False),
        sa.Column("registered_by", sa.String(200), nullable=False),
        sa.Column("evidence_by", sa.String(200)),
        sa.Column("evidence", sa.String(1000)),
        sa.Column("reviewer", sa.String(200)),
        sa.Column("verified_at", sa.String()),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("last_notice_stage", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.String(), nullable=False),
        sa.Column("updated_at", sa.String(), nullable=False))


def downgrade() -> None:
    op.drop_table("rotation_obligations")
