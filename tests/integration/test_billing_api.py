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
