#!/usr/bin/env python3
"""Generate the monthly billing invoice for one tenant or every tenant.

Each tenant's invoice is generated through ``billing.generate_invoice``,
which is idempotent: one invoice per tenant per UTC month. Running the
script again returns the existing invoice and prints ``created=false``.

This script records ledger rows only. It never charges a card and never
talks to a payment provider; a provider is an owner decision (§25).

Examples:
    uv run python scripts/run_billing.py
    uv run python scripts/run_billing.py --tenant-id ten_x
    uv run python scripts/run_billing.py --period 2026-12
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sqlalchemy import select  # noqa: E402

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.models import Tenant  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory, set_tenant  # noqa: E402
from sentriqon_api.services.billing import generate_invoice, period_key_for  # noqa: E402


def parse_period(value: str | None) -> datetime:
    """Parse ``YYYY-MM`` into the first UTC instant of that month."""
    if value is None:
        return datetime.now(UTC)
    try:
        year_text, month_text = value.split("-", 1)
        return datetime(int(year_text), int(month_text), 1, tzinfo=UTC)
    except (ValueError, TypeError) as exc:
        raise SystemExit(f"invalid --period {value!r}; expected YYYY-MM") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon monthly invoice generation")
    parser.add_argument("--tenant-id", help="generate for one tenant instead of every tenant")
    parser.add_argument("--period", help="UTC month as YYYY-MM (default: current month)")
    args = parser.parse_args()

    period = parse_period(args.period)
    period_key = period_key_for(period)
    settings = load_settings()
    upgrade_head(settings.database_url)
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)

    with factory() as session:
        if args.tenant_id:
            tenant_ids = [args.tenant_id]
        else:
            tenant_ids = list(session.scalars(select(Tenant.id).order_by(Tenant.id)))

    for tenant_id in tenant_ids:
        with factory() as session:
            # Bind the tenant first on a fresh session so PostgreSQL RLS
            # (ADR-0021) sees this tenant's scan rows and invoices.
            set_tenant(session, tenant_id)
            invoice, created = generate_invoice(
                session, tenant_id=tenant_id, actor="billing-cli", period=period
            )
            session.commit()
            print(
                f"{tenant_id} period={period_key} invoice={invoice.id} "
                f"status={invoice.status} amount_minor={invoice.amount_minor} "
                f"created={'true' if created else 'false'}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
