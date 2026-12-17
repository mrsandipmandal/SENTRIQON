"""Migration path proofs (ADR-0021): fresh databases via Alembic only."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from alembic import command
from alembic.script import ScriptDirectory

from sentriqon_api.db.migrate import alembic_config, upgrade_head


def test_fresh_sqlite_reaches_current_schema_via_migrations(tmp_path: Path) -> None:
    db = tmp_path / "fresh.db"
    url = f"sqlite:///{db}"
    upgrade_head(url)

    config = alembic_config(url)
    script = ScriptDirectory.from_config(config)
    assert script.get_current_head() == "e8f0a1b2c3d4"

    conn = sqlite3.connect(db)
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for expected in {
        "tenants",
        "users",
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
        "alembic_version",
    }:
        assert expected in tables, expected
    tenant_cols = {row[1] for row in conn.execute("PRAGMA table_info(tenants)")}
    assert {
        "max_scans_per_month",
        "max_scans_per_minute",
        "evidence_retention_days",
        "billing_unit_price_minor",
        "billing_currency",
        "billing_unit",
    } <= tenant_cols
    invoice_cols = {row[1] for row in conn.execute("PRAGMA table_info(invoices)")}
    assert {"period_key", "amount_minor", "paid_at"} <= invoice_cols
    artifact_cols = {row[1] for row in conn.execute("PRAGMA table_info(artifacts)")}
    assert "retention_expires_at" in artifact_cols
    tenant_col_rows = {row[1]: row for row in conn.execute("PRAGMA table_info(tenants)")}
    # ADR-0027: retention default 365 days, column not nullable.
    assert tenant_col_rows["evidence_retention_days"][3] == 1
    assert str(tenant_col_rows["evidence_retention_days"][4]).strip("'") == "365"
    stamp = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
    assert stamp == "e8f0a1b2c3d4"
    conn.close()


def test_upgrade_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "twice.db"
    url = f"sqlite:///{db}"
    upgrade_head(url)
    upgrade_head(url)  # second run is a no-op, not an error
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "e8f0a1b2c3d4"
    conn.close()


def test_downgrade_and_reupgrade_sqlite(tmp_path: Path) -> None:
    db = tmp_path / "cycle.db"
    url = f"sqlite:///{db}"
    upgrade_head(url)
    command.downgrade(alembic_config(url), "acbcfb66823f")
    command.upgrade(alembic_config(url), "head")
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "e8f0a1b2c3d4"
    conn.close()
