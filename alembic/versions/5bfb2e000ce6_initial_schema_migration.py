"""Initial schema migration

Revision ID: 5bfb2e000ce6
Revises:
Create Date: 2026-06-30 21:38:38.287009

Baseline migration ensuring all SQLAlchemy-declared tables exist idempotently.
"""
from typing import Sequence, Union

from alembic import op
from src.database import Base

# revision identifiers, used by Alembic.
revision: str = "5bfb2e000ce6"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create all baseline tables if they do not already exist."""
    Base.metadata.create_all(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    """No-op downgrade on baseline schema to prevent accidental production data loss."""
    pass
