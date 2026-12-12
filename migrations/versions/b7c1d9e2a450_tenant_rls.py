"""tenant row-level security (ADR-0021)

Revision ID: b7c1d9e2a450
Revises: acbcfb66823f
Create Date: 2026-12-12

Enables PostgreSQL row-level security on every tenant-owned table.
Each policy compares the row's ``tenant_id`` with the transaction-local
setting ``app.current_tenant``, which the application sets per request
and per worker job (see ``db/session.py``). A row is visible only when
the setting equals its tenant. With no setting (empty string) no row
is visible, so a forgotten ``set_tenant`` fails closed.

On SQLite this migration is a no-op: RLS is a PostgreSQL feature and
the test suite uses SQLite, where tenant isolation stays in the
service layer only.

The migration role keeps ``BYPASSRLS`` (it owns the tables), so the
policies constrain application sessions that connect as a non-owner,
non-superuser role. Application connections must use such a role
(e.g. ``sentriqon_app``); connections as the table owner or a
superuser bypass RLS by PostgreSQL design. See ADR-0021.

The ``sentriqon_app`` role gets table grants here (``ALL`` on tenant
tables, ``USAGE`` on sequences) so a deployment that creates that
role before migrating can connect at once; the migration creates the
role if it is missing. Table ownership stays with the migration
role, which is what makes RLS bind the app role.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "b7c1d9e2a450"
down_revision: str | None = "acbcfb66823f"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES = (
    "memberships",
    "api_credentials",
    "targets",
    "scopes",
    "authorization_records",
    "artifacts",
    "scan_plans",
    "approvals",
    "scans",
    "audit_events",
    "tool_runs",
    "findings",
    "finding_evidence",
    "remediations",
    "retests",
    "reports",
    "target_assets",
    "auth_profiles",
    "invoices",
    "payments",
)


def upgrade() -> None:
    if op.get_context().as_sql:
        # Offline SQL generation: emit the statements for review; the
        # dialect guard below cannot run without a live connection.
        for table in TENANT_TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
            op.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                f"USING (tenant_id = current_setting('app.current_tenant', true)) "
                f"WITH CHECK (tenant_id = current_setting('app.current_tenant', true));"
            )
        return
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute(
        "DO $$ BEGIN "
        "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentriqon_app') THEN "
        "CREATE ROLE sentriqon_app LOGIN; "
        "END IF; END $$;"
    )
    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table};")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (tenant_id = current_setting('app.current_tenant', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.current_tenant', true));"
        )
        op.execute(f"GRANT ALL ON TABLE {table} TO sentriqon_app;")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sentriqon_app;")


def downgrade() -> None:
    if op.get_context().as_sql:
        for table in reversed(TENANT_TABLES):
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table};")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")
        return
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in reversed(TENANT_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table};")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")
