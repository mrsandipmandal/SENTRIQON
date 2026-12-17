"""evidence retention default 365 days (ADR-0027)

Revision ID: e8f0a1b2c3d4
Revises: c4f1a2b3d4e5
Create Date: 2026-12-17

The owner decided a concrete 365-day retention period (ADR-0027). Existing
tenants that still had NULL (keep forever) are set to 365 days, and the
column becomes NOT NULL with server default 365. A tenant admin may still
set a different value between 1 and 3650 days through the retention API.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e8f0a1b2c3d4"
down_revision: str | None = "c4f1a2b3d4e5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        sa.text("UPDATE tenants SET evidence_retention_days = 365 WHERE evidence_retention_days IS NULL")
    )
    with op.batch_alter_table("tenants", schema=None) as batch_op:
        batch_op.alter_column(
            "evidence_retention_days",
            existing_type=sa.Integer(),
            existing_nullable=True,
            nullable=False,
            server_default="365",
        )
    # The app role starts the API/worker path, which calls upgrade_head().
    # At head that only reads alembic_version, so grant SELECT on that table.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("GRANT SELECT ON TABLE alembic_version TO sentriqon_app;")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("REVOKE SELECT ON TABLE alembic_version FROM sentriqon_app;")
    with op.batch_alter_table("tenants", schema=None) as batch_op:
        batch_op.alter_column(
            "evidence_retention_days",
            existing_type=sa.Integer(),
            existing_nullable=False,
            nullable=True,
            server_default=None,
        )
