"""Add 'stopping' status to monitoring_sessions check constraint.

Revision ID: 0002_add_stopping_status
Revises: 0001_initial_foundation
Create Date: 2026-12-25 12:12:00.000000
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "0002_add_stopping_status"
down_revision: Union[str, None] = "0001_initial_foundation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("monitoring_sessions") as batch_op:
        batch_op.drop_constraint("ck_monitoring_status", type_="check")
        batch_op.create_check_constraint(
            "ck_monitoring_status",
            "status IN ('active', 'stopping', 'inactive', 'error', 'permission_denied')",
        )


def downgrade() -> None:
    with op.batch_alter_table("monitoring_sessions") as batch_op:
        batch_op.drop_constraint("ck_monitoring_status", type_="check")
        batch_op.create_check_constraint(
            "ck_monitoring_status",
            "status IN ('active', 'inactive', 'error', 'permission_denied')",
        )
