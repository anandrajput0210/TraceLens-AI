"""add stable finding identity fields

Revision ID: 0003_finding_identity
Revises: 0002_api_keys
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0003_finding_identity"
down_revision: Union[str, None] = "0002_api_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("fingerprint", sa.String(64), nullable=True))
    op.add_column("findings", sa.Column("detected_by", sa.String(32), nullable=False, server_default="tracelens"))


def downgrade() -> None:
    op.drop_column("findings", "detected_by")
    op.drop_column("findings", "fingerprint")
