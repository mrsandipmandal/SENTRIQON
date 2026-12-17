"""Tenant billing ledger (Phase 4 step 3, mechanics only; ADR-0022).

Records charges, invoices, and payments. This system never charges a
card and never moves money: a payment-provider charge needs an owner
decision on the provider first (§25), and none was picked. What exists
here is the ledger an operator or a future provider webhook writes to.

Rules:

- A tenant's configured unit price (``tenants.billing_unit_price_minor``,
  minor units per unit of ``tenants.billing_unit``; default 0 = no
  charge) times the quantity used in a period is the invoice amount.
  The only unit available today is ``scan``, counted like the monthly
  quota.
- One invoice per tenant per period (``YYYY-MM``, UTC). Generating
  twice for the same period returns the existing invoice.
- Invoice status moves ``draft -> issued -> paid`` (a zero-amount
  invoice is paid at generation). Payments never make an invoice
  amount negative and never mark a draft paid; an issued invoice
  becomes paid when recorded payments cover its amount.
- Every query filters by ``tenant_id``. Cross-tenant ids raise
  NotFound (404). Every change writes an audit event.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import Invoice, Payment, Scan, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import audit
from sentriqon_api.services.quotas import month_window

MIN_UNIT_PRICE_MINOR = 0
MAX_UNIT_PRICE_MINOR = 100_000_000
BILLING_UNITS = frozenset({"scan"})


def period_key_for(moment: datetime) -> str:
    start, _ = month_window(moment)
    return f"{start.year:04d}-{start.month:02d}"


def _get_tenant(session: Session, tenant_id: str) -> Tenant:
    tenant = session.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None:
        raise NotFound("tenant not found")
    return tenant


def _get_invoice(session: Session, *, tenant_id: str, invoice_id: str) -> Invoice:
    invoice = session.scalar(
        select(Invoice).where(Invoice.id == invoice_id, Invoice.tenant_id == tenant_id)
    )
    if invoice is None:
        raise NotFound("invoice not found")
    return invoice


def _count_scans(session: Session, *, tenant_id: str, start: datetime, end: datetime) -> int:
    count = session.scalar(
        select(func.count(Scan.id)).where(
            Scan.tenant_id == tenant_id, Scan.created_at >= start, Scan.created_at < end
        )
    )
    return int(count or 0)


def payments_total(session: Session, *, tenant_id: str, invoice_id: str) -> int:
    total = session.scalar(
        select(func.coalesce(func.sum(Payment.amount_minor), 0)).where(
            Payment.tenant_id == tenant_id, Payment.invoice_id == invoice_id
        )
    )
    return int(total or 0)


def configure_pricing(
    session: Session,
    *,
    tenant_id: str,
    actor: str,
    unit_price_minor: int,
    currency: str | None = None,
    unit: str | None = None,
) -> Tenant:
    """Set this tenant's unit price (minor units; 0 = no charge)."""
    if not (MIN_UNIT_PRICE_MINOR <= unit_price_minor <= MAX_UNIT_PRICE_MINOR):
        raise PolicyViolation(
            "invalid_billing_price",
            f"unit price must be between {MIN_UNIT_PRICE_MINOR} and {MAX_UNIT_PRICE_MINOR}",
            status_code=400,
        )
    if unit is not None and unit not in BILLING_UNITS:
        raise PolicyViolation(
            "invalid_billing_unit",
            f"unit must be one of: {', '.join(sorted(BILLING_UNITS))}",
            status_code=400,
        )
    if currency is not None and (len(currency) != 3 or not currency.isalpha()):
        raise PolicyViolation(
            "invalid_billing_currency",
            "currency must be a 3-letter code such as USD or EUR",
            status_code=400,
        )
    tenant = _get_tenant(session, tenant_id)
    tenant.billing_unit_price_minor = unit_price_minor
    if currency is not None:
        tenant.billing_currency = currency.upper()
    if unit is not None:
        tenant.billing_unit = unit
    session.flush()
    audit.record(
        session,
        tenant_id=tenant.id,
        actor=actor,
        action="tenant.billing.configure",
        object_type="tenant",
        object_id=tenant.id,
        detail={
            "billing_unit_price_minor": tenant.billing_unit_price_minor,
            "billing_currency": tenant.billing_currency,
            "billing_unit": tenant.billing_unit,
        },
    )
    return tenant


def generate_invoice(
    session: Session,
    *,
    tenant_id: str,
    actor: str,
    period: datetime | None = None,
) -> tuple[Invoice, bool]:
    """Create (or return) the invoice for one UTC month period.

    Returns ``(invoice, created)``. The price is read from the tenant at
    generation time and frozen on the invoice row, so a later price
    change never rewrites an issued invoice.
    """
    tenant = _get_tenant(session, tenant_id)
    moment = period or datetime.now(UTC)
    start, end = month_window(moment)
    key = period_key_for(moment)
    existing = session.scalar(
        select(Invoice).where(Invoice.tenant_id == tenant_id, Invoice.period_key == key)
    )
    if existing is not None:
        return existing, False
    quantity = _count_scans(session, tenant_id=tenant_id, start=start, end=end)
    amount = quantity * tenant.billing_unit_price_minor
    invoice = Invoice(
        tenant_id=tenant_id,
        period_key=key,
        status="paid" if amount == 0 else "draft",
        unit=tenant.billing_unit,
        currency=tenant.billing_currency,
        unit_price_minor=tenant.billing_unit_price_minor,
        quantity=quantity,
        amount_minor=amount,
        paid_at=start if amount == 0 else None,
        period_start=start,
        period_end=end,
    )
    session.add(invoice)
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="invoice.generate",
        object_type="invoice",
        object_id=invoice.id,
        detail={
            "period_key": key,
            "amount_minor": amount,
            "currency": invoice.currency,
            "quantity": quantity,
        },
    )
    return invoice, True


def issue_invoice(session: Session, *, tenant_id: str, actor: str, invoice_id: str) -> Invoice:
    """Move a draft invoice to issued. A paid invoice is refused."""
    invoice = _get_invoice(session, tenant_id=tenant_id, invoice_id=invoice_id)
    if invoice.status == "paid":
        raise PolicyViolation("invoice_paid", "invoice is already paid", status_code=400)
    if invoice.status != "draft":
        raise PolicyViolation(
            "invoice_not_draft", f"invoice status is {invoice.status}", status_code=400
        )
    invoice.status = "issued"
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="invoice.issue",
        object_type="invoice",
        object_id=invoice.id,
        detail={"period_key": invoice.period_key},
    )
    return invoice


def record_payment(
    session: Session,
    *,
    tenant_id: str,
    actor: str,
    invoice_id: str,
    amount_minor: int,
    method: str = "manual",
    provider_ref: str | None = None,
) -> Payment:
    """Record money received against an issued invoice.

    Refuses a draft or paid invoice, a non-positive amount, and an
    overpayment. When payments cover the amount, the invoice becomes
    paid and ``paid_at`` is set.
    """
    if amount_minor <= 0:
        raise PolicyViolation(
            "invalid_payment_amount", "amount_minor must be positive", status_code=400
        )
    invoice = _get_invoice(session, tenant_id=tenant_id, invoice_id=invoice_id)
    if invoice.status != "issued":
        raise PolicyViolation(
            "invoice_not_issued",
            f"payments need an issued invoice; status is {invoice.status}",
            status_code=400,
        )
    if provider_ref is not None:
        duplicate = session.scalar(
            select(Payment.id).where(
                Payment.tenant_id == tenant_id, Payment.provider_ref == provider_ref
            )
        )
        if duplicate is not None:
            raise PolicyViolation(
                "duplicate_provider_ref",
                f"provider_ref {provider_ref!r} is already recorded",
                status_code=400,
            )
    already = payments_total(session, tenant_id=tenant_id, invoice_id=invoice.id)
    if already + amount_minor > invoice.amount_minor:
        raise PolicyViolation(
            "payment_exceeds_invoice",
            "payment would exceed the invoice amount",
            status_code=400,
        )
    payment = Payment(
        tenant_id=tenant_id,
        invoice_id=invoice.id,
        amount_minor=amount_minor,
        currency=invoice.currency,
        method=method,
        provider_ref=provider_ref,
    )
    session.add(payment)
    session.flush()
    if already + amount_minor == invoice.amount_minor:
        invoice.status = "paid"
        invoice.paid_at = as_utc(payment.recorded_at)
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="invoice.payment.record",
        object_type="invoice",
        object_id=invoice.id,
        detail={
            "payment_id": payment.id,
            "amount_minor": amount_minor,
            "method": method,
        },
    )
    return payment


def list_invoices(session: Session, *, tenant_id: str) -> list[Invoice]:
    _get_tenant(session, tenant_id)
    return list(
        session.scalars(
            select(Invoice)
            .where(Invoice.tenant_id == tenant_id)
            .order_by(Invoice.period_start.desc())
            .limit(200)
        )
    )


def invoice_view(session: Session, invoice: Invoice) -> dict[str, object]:
    paid = payments_total(session, tenant_id=invoice.tenant_id, invoice_id=invoice.id)
    return {
        "id": invoice.id,
        "tenant_id": invoice.tenant_id,
        "period_key": invoice.period_key,
        "status": invoice.status,
        "unit": invoice.unit,
        "currency": invoice.currency,
        "unit_price_minor": invoice.unit_price_minor,
        "quantity": invoice.quantity,
        "amount_minor": invoice.amount_minor,
        "paid_minor": paid,
        "balance_minor": invoice.amount_minor - paid,
        "paid_at": as_utc(invoice.paid_at).isoformat() if invoice.paid_at else None,
        "period_start": as_utc(invoice.period_start).isoformat(),
        "period_end": as_utc(invoice.period_end).isoformat(),
        "created_at": as_utc(invoice.created_at).isoformat(),
    }


def invoice_document(session: Session, *, tenant_id: str, invoice_id: str) -> dict[str, object]:
    """Return the ledger view of one invoice plus the tenant display name.

    Tenant-scoped: another tenant's invoice id raises NotFound (404).
    """
    invoice = _get_invoice(session, tenant_id=tenant_id, invoice_id=invoice_id)
    tenant = _get_tenant(session, tenant_id)
    document: dict[str, object] = dict(invoice_view(session, invoice))
    document["tenant_name"] = tenant.name
    document["tenant_slug"] = tenant.slug
    return document
