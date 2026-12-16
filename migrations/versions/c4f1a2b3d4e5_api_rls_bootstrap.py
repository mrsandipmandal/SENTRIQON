"""API RLS bootstrap: key lookup policy, tenant grants, queued-scan lookup

Revision ID: c4f1a2b3d4e5
Revises: b7c1d9e2a450
Create Date: 2026-12-15

The first RLS migration made every tenant table fail closed when no
``app.current_tenant`` is bound. Two application paths legitimately run
before a tenant is known:

- API-key authentication reads ``api_credentials`` by lookup id. The
  ``api_key_lookup`` policy exposes only the row whose ``lookup_id`` matches
  the transaction-local ``app.api_key_lookup`` setting (empty setting sees
  nothing). The secret hash check still decides the principal.
- The worker's ``--once`` loop needs the tenants that have queued scans.
  ``sentriqon_queued_scans`` is a SECURITY DEFINER function owned by the
  migration role that returns only ``(tenant_id, scan_id)`` for queued rows;
  each scan is then executed inside its own tenant binding.

``tenants`` has no ``tenant_id`` column and is not RLS-enabled, so the
application role gets SELECT/UPDATE on it (service-layer tenant filters still
scope every query). On SQLite these PostgreSQL-only steps are no-ops.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "c4f1a2b3d4e5"
down_revision: str | None = "b7c1d9e2a450"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UPGRADE_STATEMENTS = (
    "GRANT SELECT, UPDATE ON TABLE tenants TO sentriqon_app;",
    "DROP POLICY IF EXISTS api_key_lookup ON api_credentials;",
    (
        "CREATE POLICY api_key_lookup ON api_credentials FOR SELECT "
        "USING (lookup_id = current_setting('app.api_key_lookup', true));"
    ),
    (
        "CREATE OR REPLACE FUNCTION sentriqon_queued_scans(max_rows integer DEFAULT 100) "
        "RETURNS TABLE (tenant_id text, scan_id text) "
        "LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ "
        "SELECT s.tenant_id, s.id FROM scans s "
        "WHERE s.status = 'queued' ORDER BY s.created_at LIMIT max_rows $$;"
    ),
    "REVOKE ALL ON FUNCTION sentriqon_queued_scans(integer) FROM PUBLIC;",
    "GRANT EXECUTE ON FUNCTION sentriqon_queued_scans(integer) TO sentriqon_app;",
)

_DOWNGRADE_STATEMENTS = (
    "DROP FUNCTION IF EXISTS sentriqon_queued_scans(integer);",
    "DROP POLICY IF EXISTS api_key_lookup ON api_credentials;",
    "REVOKE SELECT, UPDATE ON TABLE tenants FROM sentriqon_app;",
)


def upgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().dialect.name != "postgresql":
        return
    for statement in _UPGRADE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    if not op.get_context().as_sql and op.get_bind().dialect.name != "postgresql":
        return
    for statement in _DOWNGRADE_STATEMENTS:
        op.execute(statement)
