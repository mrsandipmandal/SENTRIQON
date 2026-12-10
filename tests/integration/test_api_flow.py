"""End-to-end HTTP flow plus tenant isolation and role enforcement."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from tests.conftest import auth_headers


def _future_iso(days: int = 7) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def _register_verified_target(client: TestClient) -> str:
    created = client.post("/api/v1/targets", json={"kind": "web", "value": "https://app.acme.test"})
    assert created.status_code == 201, created.text
    target = created.json()

    verified = client.post(
        f"/api/v1/targets/{target['id']}/verify",
        json={"observed_token": target["verification_token"]},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["verification_status"] == "verified"
    return target["id"]


def _create_scope(client: TestClient, target_id: str) -> str:
    response = client.post(
        "/api/v1/scopes",
        json={
            "target_id": target_id,
            "hosts": ["app.acme.test"],
            "url_prefixes": ["https://app.acme.test/"],
            "ports": [443],
            "environment": "staging",
            "exclusions": [],
            "allowed_test_categories": ["passive", "web"],
            "max_requests_per_second": 3,
            "max_concurrency": 2,
            "max_duration_seconds": 1800,
            "expires_at": _future_iso(),
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_full_flow_creates_scan(
    client: TestClient, admin: tuple[object, str], make_key: object
) -> None:
    tenant, _ = admin
    make = make_key
    _, auditor_key = make(tenant.id, "auditor")  # type: ignore[operator]

    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    auth = client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target_id,
            "evidence_ref": "sow://acme/2026-01",
            "expires_at": _future_iso(30),
        },
    )
    assert auth.status_code == 201, auth.text

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "staging",
        },
    )
    assert plan.status_code == 201, plan.text
    plan_id = plan.json()["id"]
    assert plan.json()["status"] == "awaiting_approval"

    approval = client.post(
        f"/api/v1/scan-plans/{plan_id}/approve", json={"expires_at": _future_iso()}
    )
    assert approval.status_code == 201, approval.text
    approval_id = approval.json()["id"]

    started = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan_id,
            "approval_id": approval_id,
            "idempotency_key": "ticket-4821-scan-1",
        },
    )
    assert started.status_code == 201, started.text
    assert started.json()["status"] == "queued"

    replay = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan_id,
            "approval_id": approval_id,
            "idempotency_key": "ticket-4821-scan-1",
        },
    )
    assert replay.status_code == 200, replay.text
    assert replay.json()["id"] == started.json()["id"]

    audit = TestClient(client.app).get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert audit.status_code == 200, audit.text
    actions = {event["action"] for event in audit.json()}
    assert {"target.register", "target.verify", "plan.approve", "scan.start"} <= actions


def test_scan_before_approval_is_refused(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)
    plan = client.post(
        "/api/v1/scan-plans",
        json={"target_id": target_id, "scope_id": scope_id},
    ).json()

    response = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan["id"],
            "approval_id": "apr_fake",
            "idempotency_key": "ticket-x",
        },
    )

    assert response.status_code == 409
    assert response.json()["code"] == "plan_not_approved"


def test_scan_start_rejects_extra_fields(client: TestClient) -> None:
    response = client.post(
        "/api/v1/scans",
        json={
            "plan_id": "pln_1",
            "approval_id": "apr_1",
            "idempotency_key": "k",
            "command": "nmap 10.0.0.1",
        },
    )

    assert response.status_code == 422


def test_missing_api_key_is_rejected(client: TestClient) -> None:
    response = client.get("/api/v1/targets", headers={"X-API-Key": ""})

    assert response.status_code == 401


def test_analyst_cannot_approve(
    client: TestClient, admin: tuple[object, str], make_key: object
) -> None:
    tenant, _ = admin
    make = make_key
    _, analyst_key = make(tenant.id, "security_analyst")  # type: ignore[operator]

    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)
    plan = client.post(
        "/api/v1/scan-plans",
        json={"target_id": target_id, "scope_id": scope_id},
    ).json()

    response = client.post(
        f"/api/v1/scan-plans/{plan['id']}/approve",
        json={"expires_at": _future_iso()},
        headers=auth_headers(analyst_key),
    )

    assert response.status_code == 403
    assert response.json()["code"] == "insufficient_role"


def test_cross_tenant_scan_is_not_visible(
    client: TestClient,
    session_factory: object,
    admin: tuple[object, str],
) -> None:
    from sqlalchemy.orm import Session, sessionmaker

    from sentriqon_api.services.identity import bootstrap_admin

    tenant, _ = admin
    factory: sessionmaker[Session] = session_factory  # type: ignore[assignment]
    with factory() as session:
        other_tenant, other_key = bootstrap_admin(
            session,
            tenant_name="Globex",
            slug="globex",
            email="admin@globex.test",
            display_name="Globex Admin",
        )
        session.commit()

    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)
    client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target_id,
            "evidence_ref": "sow://acme/2026-01",
            "expires_at": _future_iso(30),
        },
    )
    plan = client.post(
        "/api/v1/scan-plans",
        json={"target_id": target_id, "scope_id": scope_id},
    ).json()
    approval = client.post(
        f"/api/v1/scan-plans/{plan['id']}/approve", json={"expires_at": _future_iso()}
    ).json()
    scan = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan["id"],
            "approval_id": approval["id"],
            "idempotency_key": "acme-1",
        },
    ).json()

    stolen = TestClient(client.app).get(
        f"/api/v1/scans/{scan['id']}", headers=auth_headers(other_key)
    )

    assert stolen.status_code == 404
    assert other_tenant.id != tenant.id
