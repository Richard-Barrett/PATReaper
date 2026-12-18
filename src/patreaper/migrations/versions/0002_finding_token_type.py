"""Distinguish classic from fine-grained compromised-token findings.

Existing findings are backfilled as classic for backward compatibility.
"""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("token_type", sa.String(32),
                                        nullable=False, server_default="classic"))


def downgrade() -> None:
    op.drop_column("findings", "token_type")
