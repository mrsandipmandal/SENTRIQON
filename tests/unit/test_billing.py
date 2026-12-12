"""Billing ledger tests (ADR-0022). No provider charge exists."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Scan, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import billing


def _seed_scans(session: Session, tenant_id: str, count: int, when: datetime) -> None:
    for i in range(count):
        session.add(
            Scan(
                tenant_id=tenant_id,
                plan_id="pln_x",
                approval_id="apr_x",
                status="completed",
                idempotency_key=f"key-{i}",
                created_at=when + timedelta(days=i),
            )
        )
    session.flush()


def test_zero_price_invoice_is_paid_and_idempotent(
    session: Session, admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    _seed_scans(session, tenant.id, 2, datetime(2026, 11, 3, tzinfo=UTC))
    invoice, created = billing.generate_invoice(
        session, tenant_id=tenant.id, actor="a", period=datetime(2026, 11, 20, tzinfo=UTC)
    )
    assert created
    assert invoice.status == "paid" and invoice.amount_minor == 0 and invoice.quantity == 2
    again, created2 = billing.generate_invoice(
        session, tenant_id=tenant.id, actor="a", period=datetime(2026, 11, 1, tzinfo=UTC)
    )
    assert not created2 and again.id == invoice.id


def test_charge_issue_pay_flow_and_overpay_refused(
    session: Session, admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    billing.configure_pricing(
        session, tenant_id=tenant.id, actor="a", unit_price_minor=250, currency="eur"
    )
    _seed_scans(session, tenant.id, 4, datetime(2026, 10, 2, tzinfo=UTC))
    invoice, _ = billing.generate_invoice(
        session, tenant_id=tenant.id, actor="a", period=datetime(2026, 10, 15, tzinfo=UTC)
    )
    assert invoice.amount_minor == 1000 and invoice.currency == "EUR" and invoice.status == "draft"
    # Payment on a draft is refused.
    with pytest.raises(PolicyViolation):
        billing.record_payment(
            session, tenant_id=tenant.id, actor="a", invoice_id=invoice.id, amount_minor=1
        )
    billing.issue_invoice(session, tenant_id=tenant.id, actor="a", invoice_id=invoice.id)
    with pytest.raises(PolicyViolation):
        billing.record_payment(
            session, tenant_id=tenant.id, actor="a", invoice_id=invoice.id, amount_minor=1001
        )
    billing.record_payment(
        session, tenant_id=tenant.id, actor="a", invoice_id=invoice.id, amount_minor=400
    )
    assert invoice.status == "issued"
    billing.record_payment(
        session, tenant_id=tenant.id, actor="a", invoice_id=invoice.id, amount_minor=600
    )
    assert invoice.status == "paid" and invoice.paid_at is not None
    view = billing.invoice_view(session, invoice)
    assert view["paid_minor"] == 1000 and view["balance_minor"] == 0


def test_cross_tenant_invoice_is_not_found(
    session: Session, admin: tuple[Tenant, str], session_factory
) -> None:
    tenant, _ = admin
    invoice, _ = billing.generate_invoice(
        session, tenant_id=tenant.id, actor="a", period=datetime(2026, 9, 10, tzinfo=UTC)
    )
    with session_factory() as other:
        other_tenant = Tenant(name="Other", slug="other-billing")
        other.add(other_tenant)
        other.flush()
        with pytest.raises(NotFound):
            billing.issue_invoice(
                other, tenant_id=other_tenant.id, actor="b", invoice_id=invoice.id
            )
        assert billing.list_invoices(other, tenant_id=other_tenant.id) == []
