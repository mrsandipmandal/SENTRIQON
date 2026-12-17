#!/usr/bin/env python3
"""Purge expired artifact bytes for one tenant or every tenant (ADR-0021).

The expiry is computed at ingest from ``tenants.evidence_retention_days``
(default 365 days, owner decision ADR-0027; never empty). This script runs the purge job
that deletes the expired bytes through the storage interface and marks
the artifact rows ``purged``. It never deletes scan, finding, or report
rows: the record of what was tested stays.

Examples:
    uv run python scripts/run_retention.py
    uv run python scripts/run_retention.py --tenant-id ten_x
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sqlalchemy import select  # noqa: E402

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.models import Tenant  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory, set_tenant  # noqa: E402
from sentriqon_api.services.retention import purge_expired_artifacts  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon artifact retention purge")
    parser.add_argument("--tenant-id", help="purge one tenant instead of every tenant")
    args = parser.parse_args()

    settings = load_settings()
    upgrade_head(settings.database_url)
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)

    with factory() as session:
        if args.tenant_id:
            tenant_ids = [args.tenant_id]
        else:
            tenant_ids = list(session.scalars(select(Tenant.id).order_by(Tenant.id)))

    total = 0
    for tenant_id in tenant_ids:
        with factory() as session:
            # Bind the tenant first on a fresh session so PostgreSQL RLS
            # (ADR-0021) sees this tenant's artifact rows.
            set_tenant(session, tenant_id)
            count = purge_expired_artifacts(session, tenant_id=tenant_id, actor="retention-cli")
            session.commit()
        total += count
        print(f"{tenant_id} purged={count}")
    print(f"total purged={total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
