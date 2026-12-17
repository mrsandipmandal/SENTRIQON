"""Billing API flow (ADR-0022): pricing, invoice, issue, payment."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentriqon_api.db.models import Tenant


def test_billing_endpoints(client: TestClient, admin: tuple[Tenant, str]) -> None:
    tenant, _ = admin
    r = client.put(
        "/api/v1/tenant/billing/pricing",
        json={"unit_price_minor": 100, "currency": "USD", "unit": "scan"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["billing_unit_price_minor"] == 100

    r = client.post("/api/v1/tenant/billing/invoices", json={})
    assert r.status_code == 200, r.text
    invoice = r.json()
    assert invoice["tenant_id"] == tenant.id
    assert invoice["status"] in {"draft", "paid"}
    invoice_id = invoice["id"]

    if invoice["status"] == "draft":
        r = client.post(f"/api/v1/tenant/billing/invoices/{invoice_id}/issue")
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "issued"
        r = client.post(
            f"/api/v1/tenant/billing/invoices/{invoice_id}/payments",
            json={"amount_minor": invoice["amount_minor"] or 1, "method": "manual"},
        )
        assert r.status_code == 200, r.text
        listing = client.get("/api/v1/tenant/billing/invoices")
        assert listing.status_code == 200
        assert any(i["id"] == invoice_id for i in listing.json())
    else:
        listing = client.get("/api/v1/tenant/billing/invoices")
        assert listing.status_code == 200
        assert listing.json()


def test_invoice_document_pdf_and_duplicate_provider_ref(
    client: TestClient, admin: tuple[Tenant, str], session_factory
) -> None:
    from datetime import UTC, datetime

    from sentriqon_api.db.models import Scan

    tenant, _ = admin
    with session_factory() as session:
        session.add(
            Scan(
                tenant_id=tenant.id,
                plan_id="pln_x",
                approval_id="apr_x",
                status="completed",
                idempotency_key="billing-api-1",
                created_at=datetime.now(UTC),
            )
        )
        session.commit()

    r = client.put(
        "/api/v1/tenant/billing/pricing",
        json={"unit_price_minor": 100, "currency": "USD", "unit": "scan"},
    )
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/tenant/billing/invoices", json={})
    assert r.status_code == 200, r.text
    invoice = r.json()
    assert invoice["status"] == "draft" and invoice["amount_minor"] == 100
    invoice_id = invoice["id"]

    document = client.get(f"/api/v1/tenant/billing/invoices/{invoice_id}/document")
    assert document.status_code == 200, document.text
    assert document.headers["content-type"].startswith("application/pdf")
    assert document.content.startswith(b"%PDF-1.4")
    assert ".pdf" in document.headers.get("content-disposition", "")

    r = client.post(f"/api/v1/tenant/billing/invoices/{invoice_id}/issue")
    assert r.status_code == 200, r.text
    first = client.post(
        f"/api/v1/tenant/billing/invoices/{invoice_id}/payments",
        json={"amount_minor": 40, "method": "provider", "provider_ref": "ch_api_1"},
    )
    assert first.status_code == 200, first.text
    duplicate = client.post(
        f"/api/v1/tenant/billing/invoices/{invoice_id}/payments",
        json={"amount_minor": 40, "method": "provider", "provider_ref": "ch_api_1"},
    )
    assert duplicate.status_code == 400, duplicate.text
    assert "duplicate_provider_ref" in duplicate.text
    rest = client.post(
        f"/api/v1/tenant/billing/invoices/{invoice_id}/payments",
        json={"amount_minor": 60, "method": "provider", "provider_ref": "ch_api_2"},
    )
    assert rest.status_code == 200, rest.text
    listing = client.get("/api/v1/tenant/billing/invoices")
    assert listing.status_code == 200
    paid = next(i for i in listing.json() if i["id"] == invoice_id)
    assert paid["status"] == "paid" and paid["balance_minor"] == 0
