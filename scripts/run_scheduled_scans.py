#!/usr/bin/env python3
"""Queue scans for approved plans on a schedule.

For every approved scan plan with a valid, unexpired approval, this script
calls ``scans.start_scan`` with an idempotency key per plan, approval and UTC
day. Running it again on the same day returns the existing scan. The full
gate still runs (scope, authorization, quota, rate limit), and the worker
still revalidates everything before execution.

This script only queues scans. It never executes a scanner.

Examples:
    uv run python scripts/run_scheduled_scans.py
    uv run python scripts/run_scheduled_scans.py --tenant-id ten_x
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sqlalchemy import select  # noqa: E402

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.base import utcnow  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.models import Approval, ScanPlan, Tenant  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory, set_tenant  # noqa: E402
from sentriqon_api.errors import NotFound, PolicyViolation  # noqa: E402
from sentriqon_api.services import approvals, scans  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentriqon scheduled scan queueing")
    parser.add_argument("--tenant-id", help="queue for one tenant instead of every tenant")
    parser.add_argument(
        "--period-key",
        help="idempotency period key (default: current UTC date, YYYY-MM-DD)",
    )
    args = parser.parse_args(argv)

    period_key = args.period_key or utcnow().strftime("%Y-%m-%d")
    if not 1 <= len(period_key) <= 40 or any(ch.isspace() for ch in period_key):
        print(
            "run_scheduled_scans: --period-key must be 1-40 characters without whitespace",
            file=sys.stderr,
        )
        return 2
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
            set_tenant(session, tenant_id)
            plan_ids = list(
                session.scalars(
                    select(ScanPlan.id)
                    .where(
                        ScanPlan.tenant_id == tenant_id,
                        ScanPlan.status == "approved",
                    )
                    .order_by(ScanPlan.id)
                )
            )
        for plan_id in plan_ids:
            with factory() as session:
                set_tenant(session, tenant_id)
                try:
                    plan = approvals.get_plan(session, tenant_id=tenant_id, plan_id=plan_id)
                    approval = session.scalar(
                        select(Approval)
                        .where(
                            Approval.tenant_id == tenant_id,
                            Approval.plan_id == plan.id,
                        )
                        .order_by(Approval.created_at.desc())
                    )
                    if approval is None or not approvals.approval_is_valid(
                        approval,
                        plan_id=plan.id,
                        scope_id=plan.scope_id,
                        now=utcnow(),
                    ):
                        print(f"{tenant_id} plan={plan_id} skipped=no_valid_approval")
                        continue
                    key = f"schedule:{plan.id}:{approval.id}:{period_key}"
                    scan, created = scans.start_scan(
                        session,
                        tenant_id=tenant_id,
                        plan_id=plan.id,
                        approval_id=approval.id,
                        idempotency_key=key,
                        actor="scheduler",
                    )
                    session.commit()
                    print(
                        f"{tenant_id} plan={plan.id} approval={approval.id} "
                        f"scan={scan.id} created={'true' if created else 'false'}"
                    )
                except (PolicyViolation, NotFound) as exc:
                    session.rollback()
                    reason = getattr(exc, "code", str(exc))
                    print(f"{tenant_id} plan={plan_id} skipped={reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
