"""Phase 10 units: monthly quota window, cap rules, key rotation.

No live scan runs here. Scans are stored rows only. No traffic is sent.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import ApiCredential, Scan
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import quotas
from sentriqon_api.services.identity import issue_credential


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _seed_scan(session: Session, tenant_id: str, *, when: datetime, key: str) -> Scan:
    scan = Scan(
        tenant_id=tenant_id,
        plan_id="pln_seed",
        approval_id="apr_seed",
        status="completed",
        idempotency_key=key,
        created_at=when,
    )
    session.add(scan)
    session.flush()
    return scan


def test_month_window_edges() -> None:
    start, end = quotas.month_window(datetime(2026, 12, 11, 9, 30, tzinfo=UTC))
    assert start == datetime(2026, 12, 1, tzinfo=UTC)
    assert end == datetime(2027, 1, 1, tzinfo=UTC)


def test_quota_status_counts_current_month_only(session, admin) -> None:
    tenant, _ = admin
    now = datetime(2026, 12, 11, tzinfo=UTC)
    _seed_scan(session, tenant.id, when=datetime(2026, 12, 2, tzinfo=UTC), key="k-dec")
    _seed_scan(session, tenant.id, when=datetime(2026, 11, 30, tzinfo=UTC), key="k-nov")
    session.commit()

    quotas.set_monthly_scan_cap(session, tenant_id=tenant.id, actor="a", cap=10)
    session.commit()
    status = quotas.quota_status(session, tenant_id=tenant.id, now=now)
    assert status["max_scans_per_month"] == 10
    assert status["scans_used"] == 1
    assert status["scans_remaining"] == 9


def test_quota_cap_bounds_are_refused(session, admin) -> None:
    tenant, _ = admin
    with pytest.raises(PolicyViolation):
        quotas.set_monthly_scan_cap(session, tenant_id=tenant.id, actor="a", cap=0)
    with pytest.raises(PolicyViolation):
        quotas.set_monthly_scan_cap(
            session, tenant_id=tenant.id, actor="a", cap=quotas.MAX_MONTHLY_SCANS + 1
        )


def test_check_scan_quota_refuses_at_cap(session, admin) -> None:
    tenant, _ = admin
    now = datetime(2026, 12, 11, tzinfo=UTC)
    _seed_scan(session, tenant.id, when=now, key="k1")
    quotas.set_monthly_scan_cap(session, tenant_id=tenant.id, actor="a", cap=1)
    session.commit()

    with pytest.raises(PolicyViolation) as caught:
        quotas.check_scan_quota(session, tenant_id=tenant.id, now=now)
    assert caught.value.code == "quota_exceeded"
    assert caught.value.status_code == 429


def test_rotate_and_revoke_credential(session, admin) -> None:
    tenant, first_key = admin
    old = session.scalar(select(ApiCredential).where(ApiCredential.tenant_id == tenant.id))
    assert old is not None

    new_record, new_key = quotas.rotate_credential(
        session, tenant_id=tenant.id, credential_id=old.id, actor="a"
    )
    session.commit()
    assert new_record.id != old.id
    assert new_key != first_key
    assert old.revoked_at is not None

    with pytest.raises(PolicyViolation):
        quotas.rotate_credential(session, tenant_id=tenant.id, credential_id=old.id, actor="a")

    quotas.revoke_credential(session, tenant_id=tenant.id, credential_id=new_record.id, actor="a")
    quotas.revoke_credential(session, tenant_id=tenant.id, credential_id=new_record.id, actor="a")
    session.commit()


def test_cross_tenant_credential_is_not_found(session, admin, session_factory) -> None:
    tenant, _ = admin
    from sentriqon_api.services.identity import bootstrap_admin

    with session_factory() as other:
        other_tenant, _ = bootstrap_admin(
            other,
            tenant_name="Other",
            slug="other10",
            email="o10@other.test",
            display_name="Other",
            role="security_lead",
        )
        other.commit()
        cred, _ = issue_credential(other, tenant_id=other_tenant.id, user_id=None, role="auditor")
        other.commit()
        with pytest.raises(NotFound):
            quotas.revoke_credential(session, tenant_id=tenant.id, credential_id=cred.id, actor="a")
