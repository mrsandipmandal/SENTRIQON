"""phase10 columns: rate limit and retention

Revision ID: 9ef8df9fc9fd
Revises:
Create Date: 2026-12-12

Adds the Phase 10 columns to a pre-existing database: the per-minute
scan-start cap, the evidence retention period, and the per-artifact
retention expiry. Tables created after this migration get the columns
from ``Base.metadata`` directly; this revision exists for the upgrade
path. On a fresh empty database the API's ``create_all`` already makes
every table with these columns, and this revision is a no-op guard
(``alembic upgrade head`` on an empty file applies it once).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "9ef8df9fc9fd"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _columns(table: str) -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if table not in inspector.get_table_names():
        return set()
    return {c["name"] for c in inspector.get_columns(table)}


def upgrade() -> None:
    if "tenants" in _columns("tenants") or _columns("tenants"):
        cols = _columns("tenants")
        with op.batch_alter_table("tenants", schema=None) as batch_op:
            if "max_scans_per_minute" not in cols:
                batch_op.add_column(sa.Column("max_scans_per_minute", sa.Integer(), nullable=True))
            if "evidence_retention_days" not in cols:
                batch_op.add_column(
                    sa.Column("evidence_retention_days", sa.Integer(), nullable=True)
                )
    cols = _columns("artifacts")
    if cols and "retention_expires_at" not in cols:
        with op.batch_alter_table("artifacts", schema=None) as batch_op:
            batch_op.add_column(
                sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=True)
            )
            batch_op.create_index(
                batch_op.f("ix_artifacts_retention_expires_at"),
                ["retention_expires_at"],
                unique=False,
            )


def downgrade() -> None:
    cols = _columns("artifacts")
    if cols and "retention_expires_at" in cols:
        with op.batch_alter_table("artifacts", schema=None) as batch_op:
            batch_op.drop_index(batch_op.f("ix_artifacts_retention_expires_at"))
            batch_op.drop_column("retention_expires_at")
    cols = _columns("tenants")
    if cols:
        with op.batch_alter_table("tenants", schema=None) as batch_op:
            if "evidence_retention_days" in cols:
                batch_op.drop_column("evidence_retention_days")
            if "max_scans_per_minute" in cols:
                batch_op.drop_column("max_scans_per_minute")
