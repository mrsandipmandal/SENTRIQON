"""Phase 3 HTTP flow: inventory ingest, auth profile, API scan, test plan."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.reports import generate_report
from sentriqon_api.scanning.worker import run_scan

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Acme API", "version": "1.0.0"},
    "servers": [{"url": "https://api.acme.test"}],
    "paths": {
        "/users": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/admin/users": {
            "delete": {
                "security": [{"bearer": []}],
                "responses": {"204": {"description": "deleted"}},
            }
        },
    },
}

WS_CONTRACT = {
    "url": "wss://api.acme.test/ws",
    "origin": "https://app.acme.test",
    "require_auth": True,
    "steps": [
        {"name": "subscribe-own", "send": '{"op":"sub"}', "expect_contains": "ok"},
        {"name": "subscribe-other", "send": '{"op":"sub","room":"x"}', "expect_denied": True},
    ],
}


def _future(days: int = 7) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"api.acme.test"}),
        url_prefixes=("https://api.acme.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def _target_and_scope(client: TestClient) -> tuple[str, str]:
    target = client.post(
        "/api/v1/targets", json={"kind": "api", "value": "https://api.acme.test"}
    ).json()
    client.post(
        f"/api/v1/targets/{target['id']}/verify",
        json={"observed_token": target["verification_token"]},
    )
    scope = client.post(
        "/api/v1/scopes",
        json={
            "target_id": target["id"],
            "hosts": ["api.acme.test"],
            "url_prefixes": ["https://api.acme.test"],
            "ports": [443],
            "environment": "staging",
            "exclusions": [],
            "allowed_test_categories": ["api"],
            "max_requests_per_second": 2,
            "max_concurrency": 1,
            "max_duration_seconds": 120,
            "expires_at": _future(),
        },
    )
    assert scope.status_code == 201, scope.text
    auth = client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target["id"],
            "evidence_ref": "sow://acme/api",
            "expires_at": _future(30),
        },
    )
    assert auth.status_code == 201, auth.text
    return target["id"], scope.json()["id"]


def test_inventory_ingest_and_assets(client: TestClient) -> None:
    target_id, _ = _target_and_scope(client)

    ingested = client.post(
        "/api/v1/inventory",
        json={"target_id": target_id, "document": json.dumps(OPENAPI), "source_name": "acme.json"},
    )
    assert ingested.status_code == 201, ingested.text
    body = ingested.json()
    assert body["kind"] == "openapi"
    assert body["operations"] == 2

    assets = client.get(f"/api/v1/targets/{target_id}/assets").json()
    names = {asset["name"] for asset in assets}
    assert names == {"GET /users", "DELETE /admin/users"}
    assert next(a for a in assets if a["name"] == "DELETE /admin/users")["auth_required"] is True


def test_invalid_inventory_is_rejected(client: TestClient) -> None:
    target_id, _ = _target_and_scope(client)

    # YAML OpenAPI now parses (ADR-0018); a document that is neither
    # OpenAPI nor a supported kind is still refused.
    response = client.post(
        "/api/v1/inventory",
        json={"target_id": target_id, "document": "hello: [1, 2\n"},
    )

    assert response.status_code == 422
    assert response.json()["code"] == "invalid_inventory"


def test_ws_contract_requires_a_valid_workflow(client: TestClient) -> None:
    target_id, _ = _target_and_scope(client)

    bad = client.post(
        "/api/v1/ws-contracts",
        json={"target_id": target_id, "contract": {"url": "wss://api.acme.test/ws"}},
    )
    assert bad.status_code == 422

    good = client.post(
        "/api/v1/ws-contracts", json={"target_id": target_id, "contract": WS_CONTRACT}
    )
    assert good.status_code == 201, good.text
    assert good.json()["name"] == "wss://api.acme.test/ws"


def test_auth_profile_refuses_plaintext_and_gates_authenticated_plans(
    client: TestClient,
) -> None:
    target_id, scope_id = _target_and_scope(client)

    plaintext = client.post(
        "/api/v1/auth-profiles",
        json={"target_id": target_id, "name": "svc", "secret_ref": "Bearer hunter2"},
    )
    assert plaintext.status_code == 422
    assert plaintext.json()["code"] == "secret_ref_required"

    created = client.post(
        "/api/v1/auth-profiles",
        json={
            "target_id": target_id,
            "name": "svc",
            "secret_ref": "vault://acme/api#token",
            "header_name": "Authorization",
        },
    )
    assert created.status_code == 201, created.text

    missing = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "authenticated",
            "environment": "staging",
        },
    )
    assert missing.status_code == 409
    assert missing.json()["code"] == "auth_profile_required"

    planned = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "authenticated",
            "environment": "staging",
            "adapter_ids": ["api-inventory"],
            "auth_profile_id": created.json()["id"],
        },
    )
    assert planned.status_code == 201, planned.text
    assert planned.json()["auth_profile_id"] == created.json()["id"]


def test_api_scan_produces_inventory_findings_and_test_plan(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    target_id, scope_id = _target_and_scope(client)
    client.post(
        "/api/v1/inventory",
        json={"target_id": target_id, "document": json.dumps(OPENAPI)},
    )
    client.post("/api/v1/ws-contracts", json={"target_id": target_id, "contract": WS_CONTRACT})

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "staging",
            "adapter_ids": ["api-inventory"],
        },
    ).json()
    approval = client.post(
        f"/api/v1/scan-plans/{plan['id']}/approve", json={"expires_at": _future()}
    ).json()
    scan = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan["id"],
            "approval_id": approval["id"],
            "idempotency_key": "api-scan-1",
        },
    )
    assert scan.status_code == 201, scan.text

    with session_factory() as session:
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.json()["id"], guard=_guard())
        session.commit()

        assert result.status == "completed"
        findings = list(
            session.scalars(select(Finding).where(Finding.scan_id == scan.json()["id"]))
        )
        assert any("without a declared authentication requirement" in f.title for f in findings)

        report = generate_report(
            session, tenant_id=tenant.id, scan_id=scan.json()["id"], report_format="json"
        )
        document = json.loads(report.content)

    checks = {item["check"] for item in document["coverage"]["test_plan"]}
    assert {"ws.handshake.auth", "ws.step.subscribe-other"} <= checks
    assert document["tools"][0]["plugin_id"] == "api-inventory"
