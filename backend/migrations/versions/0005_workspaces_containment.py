"""add retained workspaces and containment audit

Revision ID: 0005_workspaces_containment
Revises: 0004_history
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0005_workspaces_containment"
down_revision: Union[str, None] = "0004_history"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "workspaces",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("scan_id", sa.String(32), sa.ForeignKey("scans.id"), nullable=False, unique=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("owners.id"), nullable=False),
        sa.Column("relative_root", sa.String(2048), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_workspaces_owner_id", "workspaces", ["owner_id"])
    op.create_table(
        "containments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("owners.id"), nullable=False),
        sa.Column("scan_id", sa.String(32), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("relative_path", sa.String(2048), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("original_sha256", sa.String(64), nullable=False),
        sa.Column("new_sha256", sa.String(64)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("reason", sa.Text()),
        sa.Column("backup_relative_path", sa.String(2048)),
        sa.Column("original_mode", sa.Integer()),
    )
    op.create_index("ix_containments_owner_id", "containments", ["owner_id"])
    op.create_index("ix_containments_scan_id", "containments", ["scan_id"])


def downgrade() -> None:
    op.drop_index("ix_containments_scan_id", table_name="containments")
    op.drop_index("ix_containments_owner_id", table_name="containments")
    op.drop_table("containments")
    op.drop_index("ix_workspaces_owner_id", table_name="workspaces")
    op.drop_table("workspaces")
