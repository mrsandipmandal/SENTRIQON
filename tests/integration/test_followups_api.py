"""API follow-ups: verification helpers, scope dry-run, scan diff, agent enroll."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant
from tests.conftest import auth_headers
from tests.integration.test_api_flow import (
    _create_scope,
    _future_iso,
    _register_verified_target,
)


def test_target_verification_instructions_and_reverify(client: TestClient) -> None:
    created = client.post(
        "/api/v1/targets", json={"kind": "web", "value": "https://app.acme.test/path"}
    )
    assert created.status_code == 201, created.text
    target = created.json()

    instructions = client.get(f"/api/v1/targets/{target['id']}/verification-instructions")
    assert instructions.status_code == 200, instructions.text
    data = instructions.json()
    assert data["token"] == target["verification_token"]
    assert data["dns_txt_name"] == "_sentriqon-verify.app.acme.test"
    assert data["dns_txt_value"] == f"sentriqon-verification={target['verification_token']}"
    assert data["http_file_path"] == "/.well-known/sentriqon-verification.txt"
    assert data["http_file_content"] == target["verification_token"]
    assert target["verification_token"] in data["http_meta_tag"]
    assert data["verified_at"] is None

    verified = client.post(
        f"/api/v1/targets/{target['id']}/verify",
        json={"observed_token": target["verification_token"]},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["verification_status"] == "verified"

    reverified = client.post(f"/api/v1/targets/{target['id']}/reverify")
    assert reverified.status_code == 200, reverified.text
    fresh = reverified.json()
    assert fresh["verification_status"] == "pending"
    assert fresh["verified_at"] is None
    assert fresh["verification_token"] != target["verification_token"]

    again = client.get(f"/api/v1/targets/{target['id']}/verification-instructions")
    assert again.status_code == 200
    assert again.json()["token"] == fresh["verification_token"]


def test_scope_dry_run_endpoint(
    client: TestClient, admin: tuple[Tenant, str], make_key: object
) -> None:
    tenant, _ = admin
    make = make_key
    _, auditor_key = make(tenant.id, "auditor")  # type: ignore[operator]
    target = client.post(
        "/api/v1/targets", json={"kind": "web", "value": "https://93.184.216.34"}
    ).json()
    future = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    scope = client.post(
        "/api/v1/scopes",
        json={
            "target_id": target["id"],
            "hosts": ["93.184.216.34"],
            "url_prefixes": [],
            "ports": [443],
            "environment": "staging",
            "exclusions": [],
            "allowed_test_categories": [],
            "max_requests_per_second": 3,
            "max_concurrency": 2,
            "max_duration_seconds": 600,
            "expires_at": future,
        },
    )
    assert scope.status_code == 201, scope.text
    scope_id = scope.json()["id"]

    allowed = client.post("/api/v1/scopes/check", json={"url": "https://93.184.216.34/"})
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["allowed"] is True
    assert allowed.json()["scope_id"] == scope_id
    assert allowed.json()["code"] == "allowed"

    denied = client.post("/api/v1/scopes/check", json={"url": "https://other.example.test/"})
    assert denied.status_code == 200, denied.text
    assert denied.json()["allowed"] is False
    assert denied.json()["code"] == "host_not_in_scope"

    extra = client.post(
        "/api/v1/scopes/check",
        json={"url": "https://93.184.216.34/", "command": "nmap"},
    )
    assert extra.status_code == 422

    # Query strings, fragments and URL userinfo are never echoed or audited.
    secret = client.post(
        "/api/v1/scopes/check",
        json={"url": "https://user:pass@93.184.216.34/path?token=secret#frag"},
    )
    assert secret.status_code == 200, secret.text
    assert secret.json()["code"] == "userinfo_not_allowed"
    assert secret.json()["url"] == "https://93.184.216.34/path"
    body_text = secret.text
    assert "pass" not in body_text and "secret" not in body_text and "frag" not in body_text

    with TestClient(client.app) as auditor_client:
        events = auditor_client.get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert events.status_code == 200, events.text
    checks = [event for event in events.json() if event["action"] == "scope.check"]
    assert checks
    for event in checks:
        assert set(event["detail"]) == {"host", "allowed", "code"}
        assert "secret" not in str(event["detail"])
        assert "pass" not in str(event["detail"])


def test_scan_diff_endpoint(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)
    assert (
        client.post(
            "/api/v1/authorizations",
            json={
                "target_id": target_id,
                "evidence_ref": "sow://acme/2026-12",
                "expires_at": _future_iso(30),
            },
        ).status_code
        == 201
    )
    plan = client.post(
        "/api/v1/scan-plans",
        json={"target_id": target_id, "scope_id": scope_id},
    ).json()
    approval = client.post(
        f"/api/v1/scan-plans/{plan['id']}/approve", json={"expires_at": _future_iso()}
    ).json()
    base = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan["id"],
            "approval_id": approval["id"],
            "idempotency_key": f"diff-base-{uuid.uuid4()}",
        },
    ).json()
    new = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan["id"],
            "approval_id": approval["id"],
            "idempotency_key": f"diff-new-{uuid.uuid4()}",
        },
    ).json()

    def _finding(scan_id: str, fingerprint: str, title: str) -> Finding:
        return Finding(
            tenant_id=tenant.id,
            scan_id=scan_id,
            target_id=target_id,
            fingerprint=fingerprint,
            title=title,
            category="web_misconfiguration",
            severity="high",
            confidence="high",
            affected_location=f"https://app.acme.test/{title}",
            description="test",
            cwe_ids=[],
            standard_refs=[],
        )

    with session_factory() as session:
        session.add_all(
            [
                _finding(base["id"], "fp-a", "persisting"),
                _finding(base["id"], "fp-b", "fixed"),
                _finding(new["id"], "fp-a", "persisting-new"),
                _finding(new["id"], "fp-c", "added"),
            ]
        )
        session.commit()

    response = client.get(f"/api/v1/scans/{new['id']}/diff", params={"base_scan_id": base["id"]})
    assert response.status_code == 200, response.text
    diff = response.json()
    assert diff["counts"] == {"new": 1, "fixed": 1, "persisting": 1}
    assert [item["title"] for item in diff["new"]] == ["added"]
    assert [item["title"] for item in diff["fixed"]] == ["fixed"]
    assert [item["title"] for item in diff["persisting"]] == ["persisting-new"]

    from sentriqon_api.services.identity import bootstrap_admin

    with session_factory() as session:
        _other, other_key = bootstrap_admin(
            session,
            tenant_name="Globex",
            slug="globex-diff",
            email="admin@globex-diff.test",
            display_name="Globex Admin",
        )
        session.commit()
    other = client.get(
        f"/api/v1/scans/{new['id']}/diff",
        params={"base_scan_id": base["id"]},
        headers=auth_headers(other_key),
    )
    assert other.status_code == 404


def test_agent_enroll_endpoint(
    client: TestClient, admin: tuple[Tenant, str], make_key: object
) -> None:
    tenant, _ = admin
    make = make_key
    _, auditor_key = make(tenant.id, "auditor")  # type: ignore[operator]
    response = client.post("/api/v1/tenant/agent-enroll", json={"role": "security_analyst"})
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["api_key"].startswith("sq_")
    assert data["role"] == "security_analyst"
    assert data["tenant_id"] == tenant.id
    assert data["api_base"].startswith("http://")

    with TestClient(client.app) as other:
        check = other.get("/api/v1/findings", headers=auth_headers(data["api_key"]))
        assert check.status_code == 200, check.text

    # The enrollment audit event records the role only; the plaintext key
    # never appears in the audit trail.
    with TestClient(client.app) as auditor_client:
        events = auditor_client.get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert events.status_code == 200, events.text
    trail = events.json()
    enrolled = [event for event in trail if event["action"] == "agent.enroll"]
    assert enrolled
    assert enrolled[0]["detail"] == {"role": "security_analyst"}
    assert data["api_key"] not in json.dumps(trail)

    _, analyst_key = make(tenant.id, "security_analyst")  # type: ignore[operator]
    refused = client.post(
        "/api/v1/tenant/agent-enroll",
        json={"role": "security_analyst"},
        headers=auth_headers(analyst_key),
    )
    assert refused.status_code == 403


def test_agent_enroll_security_checks(
    client: TestClient, admin: tuple[Tenant, str], make_key: object
) -> None:
    tenant, _ = admin
    make = make_key
    anonymous = TestClient(client.app)
    assert (
        anonymous.post("/api/v1/tenant/agent-enroll", json={"role": "security_analyst"}).status_code
        == 401
    )
    assert (
        client.post("/api/v1/tenant/agent-enroll", json={"role": "tenant_admin"}).status_code == 422
    )
    assert (
        client.post(
            "/api/v1/tenant/agent-enroll",
            json={"role": "security_analyst", "tenant_id": "ten_other"},
        ).status_code
        == 422
    )
    for role in ("security_analyst", "auditor"):
        _, key = make(tenant.id, role)  # type: ignore[operator]
        refused = client.post(
            "/api/v1/tenant/agent-enroll",
            json={"role": "security_analyst"},
            headers=auth_headers(key),
        )
        assert refused.status_code == 403

    enrolled = client.post("/api/v1/tenant/agent-enroll", json={"role": "security_analyst"})
    assert enrolled.status_code == 201, enrolled.text
    agent_key = enrolled.json()["api_key"]
    with TestClient(client.app) as agent_client:
        assert (
            agent_client.get("/api/v1/findings", headers=auth_headers(agent_key)).status_code == 200
        )
        assert (
            agent_client.post(
                "/api/v1/tenant/agent-enroll",
                json={"role": "security_analyst"},
                headers=auth_headers(agent_key),
            ).status_code
            == 403
        )
        assert (
            agent_client.put(
                "/api/v1/tenant/quota",
                json={"max_scans_per_month": 5},
                headers=auth_headers(agent_key),
            ).status_code
            == 403
        )
    # The key is shown once by the API response and never in audit details.
    _, auditor_key = make(tenant.id, "auditor")  # type: ignore[operator]
    with TestClient(client.app) as auditor_client:
        events = auditor_client.get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert events.status_code == 200
    trail = events.json()
    enrolled_events = [event for event in trail if event["action"] == "agent.enroll"]
    assert len(enrolled_events) == 1
    assert enrolled_events[0]["detail"] == {"role": "security_analyst"}
    assert agent_key not in json.dumps(trail)


def test_verification_endpoints_do_not_leak_across_tenants(
    client: TestClient,
    session_factory: sessionmaker[Session],
) -> None:
    from sentriqon_api.services.identity import bootstrap_admin

    created = client.post(
        "/api/v1/targets", json={"kind": "web", "value": "https://app.acme.test"}
    ).json()
    with session_factory() as session:
        _other, other_key = bootstrap_admin(
            session,
            tenant_name="Globex",
            slug="globex-verify",
            email="admin@globex-verify.test",
            display_name="Globex Admin",
        )
        session.commit()

    instructions = client.get(
        f"/api/v1/targets/{created['id']}/verification-instructions",
        headers=auth_headers(other_key),
    )
    assert instructions.status_code == 404
    reverify = client.post(
        f"/api/v1/targets/{created['id']}/reverify",
        headers=auth_headers(other_key),
    )
    assert reverify.status_code == 404

    scope_id = _create_scope(client, created["id"])
    named_scope = client.post(
        "/api/v1/scopes/check",
        json={"url": "https://app.acme.test/", "scope_id": scope_id},
        headers=auth_headers(other_key),
    )
    assert named_scope.status_code == 404

    # The other tenant has no scopes of its own, so the check reports no
    # active scope and never reveals the Acme scope id.
    scope_check = client.post(
        "/api/v1/scopes/check",
        json={"url": "https://93.184.216.34/"},
        headers=auth_headers(other_key),
    )
    assert scope_check.status_code == 200
    assert scope_check.json()["allowed"] is False
    assert scope_check.json()["code"] == "no_active_scope"
    assert scope_check.json()["scope_id"] is None
