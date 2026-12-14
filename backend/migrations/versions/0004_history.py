"""add finding history and scan lifecycle fields

Revision ID: 0004_history
Revises: 0003_finding_identity
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0004_history"
down_revision: Union[str, None] = "0003_finding_identity"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None
json_type = sa.JSON().with_variant(JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("scans", sa.Column("lifecycle_summary", json_type, nullable=True))
    op.add_column("scans", sa.Column("score_delta", sa.Float(), nullable=True))
    op.create_table(
        "finding_history",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("first_seen_scan_id", sa.String(32), sa.ForeignKey("scans.id")),
        sa.Column("last_seen_scan_id", sa.String(32), sa.ForeignKey("scans.id")),
        sa.Column("times_seen", sa.Integer(), nullable=False),
        sa.Column("fixed_at", sa.DateTime(timezone=True)),
        sa.Column("regressed_count", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("last_file", sa.String(2048), nullable=False),
        sa.UniqueConstraint("project_id", "fingerprint", name="uq_history_project_fingerprint"),
    )
    op.create_index("ix_finding_history_project_id", "finding_history", ["project_id"])


def downgrade() -> None:
    op.drop_index("ix_finding_history_project_id", table_name="finding_history")
    op.drop_table("finding_history")
    op.drop_column("scans", "score_delta")
    op.drop_column("scans", "lifecycle_summary")
