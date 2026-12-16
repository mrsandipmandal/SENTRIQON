"""Phase 10 code slices (ADR-0018): rate limit comes from quotas pattern."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Tenant
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.services import rate_limit


def _tenant(session: Session, *, per_minute: int | None) -> Tenant:
    tenant = Tenant(name="T", slug=f"t-{per_minute}-{id(object()) % 99999}")
    tenant.max_scans_per_minute = per_minute
    session.add(tenant)
    session.flush()
    return tenant


def test_minute_window(session: Session) -> None:
    now = datetime(2026, 12, 12, 14, 15, 30, tzinfo=UTC)
    start, end = rate_limit.minute_window(now)
    assert start == datetime(2026, 12, 12, 14, 15, tzinfo=UTC)
    assert end == start + timedelta(minutes=1)


def test_rate_limit_none_means_no_cap_and_refuses_at_cap(session: Session) -> None:
    now = datetime.now(UTC)
    open_tenant = _tenant(session, per_minute=None)
    # None: never refuses.
    rate_limit.check_scan_rate(session, tenant_id=open_tenant.id, now=now)

    capped = _tenant(session, per_minute=1)
    from sentriqon_api.db.models import Scan

    session.add(
        Scan(
            tenant_id=capped.id,
            plan_id="pln_x",
            approval_id="apr_x",
            status="queued",
            idempotency_key="k1",
            created_at=now,
        )
    )
    session.flush()
    with pytest.raises(PolicyViolation) as exc:
        rate_limit.check_scan_rate(session, tenant_id=capped.id, now=now)
    assert exc.value.code == "rate_limit_exceeded"
    assert exc.value.status_code == 429


def test_rate_limit_status_counts_this_minute(session: Session) -> None:
    now = datetime.now(UTC)
    tenant = _tenant(session, per_minute=5)
    from sentriqon_api.db.models import Scan

    session.add(
        Scan(
            tenant_id=tenant.id,
            plan_id="pln_x",
            approval_id="apr_x",
            status="queued",
            idempotency_key="k2",
            created_at=now,
        )
    )
    session.flush()
    status = rate_limit.rate_limit_status(session, tenant_id=tenant.id, now=now)
    assert status["max_scans_per_minute"] == 5
    assert status["scans_used_this_minute"] == 1
    assert status["scans_remaining_this_minute"] == 4


def test_set_per_minute_cap_validates_range(session: Session) -> None:
    tenant = _tenant(session, per_minute=None)
    with pytest.raises(PolicyViolation) as exc:
        rate_limit.set_per_minute_cap(session, tenant_id=tenant.id, actor="admin", cap=0)
    assert exc.value.code == "invalid_rate_limit"
    updated = rate_limit.set_per_minute_cap(session, tenant_id=tenant.id, actor="admin", cap=3)
    assert updated.max_scans_per_minute == 3
