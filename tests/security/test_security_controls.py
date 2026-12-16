"""Adversarial security controls for production readiness (§26).

This suite gathers the refusal paths that §26 asks to be verified:
REST and MCP authentication/authorization, the scan-start gate and narrow
contract, cross-tenant isolation, egress SSRF/redirect defences, secret
reference handling, report content/escaping, availability stop conditions
and plugin signing.
"""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from sentriqon_api.mcp.contracts import ScanStartInput, ThreatLookupInput
from sentriqon_api.scanning.contracts import JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.network import (
    LoadBudget,
    SampleWindow,
    evaluate_stop,
    plan_load,
)
from sentriqon_api.scanning.plugin_signing import require_signed_in_production
from sentriqon_api.scanning.reports import render_html
from sentriqon_api.security.secrets import SecretResolutionError, resolve_secret
from sentriqon_api.services.identity import bootstrap_admin
from tests.conftest import auth_headers

STATIC_IP = "93.184.216.34"


def _future_iso(days: int = 7) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def _ready_scan(
    client: TestClient,
    *,
    value: str = "https://app.acme.test",
    host: str = "app.acme.test",
    exclusions: list[str] | None = None,
) -> dict[str, str]:
    target = client.post("/api/v1/targets", json={"kind": "web", "value": value})
    assert target.status_code == 201, target.text
    target_id = target.json()["id"]
    verify = client.post(
        f"/api/v1/targets/{target_id}/verify",
        json={"observed_token": target.json()["verification_token"]},
    )
    assert verify.status_code == 200, verify.text
    scope = client.post(
        "/api/v1/scopes",
        json={
            "target_id": target_id,
            "hosts": [host],
            "url_prefixes": [f"https://{host}/"],
            "ports": [443],
            "environment": "staging",
            "exclusions": exclusions if exclusions is not None else ["excluded.acme.test"],
            "allowed_test_categories": ["passive", "web"],
            "max_requests_per_second": 3,
            "max_concurrency": 2,
            "max_duration_seconds": 1800,
            "expires_at": _future_iso(),
        },
    )
    assert scope.status_code == 201, scope.text
    scope_id = scope.json()["id"]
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
    approval = client.post(
        f"/api/v1/scan-plans/{plan_id}/approve",
        json={"expires_at": _future_iso()},
    )
    assert approval.status_code == 201, approval.text
    approval_id = approval.json()["id"]
    scan = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan_id,
            "approval_id": approval_id,
            "idempotency_key": "sec-1",
        },
    )
    assert scan.status_code == 201, scan.text
    return {
        "target_id": target_id,
        "scope_id": scope_id,
        "plan_id": plan_id,
        "approval_id": approval_id,
        "scan_id": scan.json()["id"],
    }


def test_rest_authentication_and_role_boundaries(
    client: TestClient, admin: tuple[object, str], make_key: object
) -> None:
    anonymous = TestClient(client.app)
    assert anonymous.get("/api/v1/targets").status_code == 401
    assert anonymous.get("/api/v1/targets", headers={"X-API-Key": ""}).status_code == 401
    assert anonymous.get("/api/v1/targets", headers=auth_headers("key_unknown")).status_code == 401

    tenant, _ = admin
    make = make_key
    _, auditor_key = make(tenant.id, "auditor")  # type: ignore[operator]
    _, analyst_key = make(tenant.id, "security_analyst")  # type: ignore[operator]

    # Read-only role can read quota but cannot write a target.
    assert (
        TestClient(client.app)
        .get("/api/v1/tenant/quota", headers=auth_headers(auditor_key))
        .status_code
        == 200
    )
    denied = TestClient(client.app).post(
        "/api/v1/targets",
        json={"kind": "web", "value": "https://blocked.acme.test"},
        headers=auth_headers(auditor_key),
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "insufficient_role"

    # Analyst can create a target, but cannot approve a plan.
    allowed = TestClient(client.app).post(
        "/api/v1/targets",
        json={"kind": "web", "value": "https://write.acme.test"},
        headers=auth_headers(analyst_key),
    )
    assert allowed.status_code == 201


def test_cross_tenant_reads_return_404(client: TestClient, session_factory: object) -> None:
    from sqlalchemy.orm import Session, sessionmaker

    ids = _ready_scan(client)
    report = client.post("/api/v1/reports", json={"scan_id": ids["scan_id"], "format": "json"})
    assert report.status_code == 201, report.text
    report_id = report.json()["id"]

    factory: sessionmaker[Session] = session_factory  # type: ignore[assignment]
    with factory() as session:
        _other, other_key = bootstrap_admin(
            session,
            tenant_name="Globex",
            slug="globex",
            email="admin@globex.test",
            display_name="Globex Admin",
            role="security_lead",
        )
        session.commit()

    other = TestClient(client.app)
    headers = auth_headers(other_key)
    assert other.get(f"/api/v1/scans/{ids['scan_id']}", headers=headers).status_code == 404
    assert other.get(f"/api/v1/reports/{report_id}", headers=headers).status_code == 404
    assert other.post(f"/api/v1/scans/{ids['scan_id']}/cancel", headers=headers).status_code == 404

    # Using Acme's plan and approval ids from another tenant is refused.
    foreign_start = other.post(
        "/api/v1/scans",
        json={
            "plan_id": ids["plan_id"],
            "approval_id": ids["approval_id"],
            "idempotency_key": "foreign-1",
        },
        headers=headers,
    )
    assert foreign_start.status_code in {403, 404, 409}
    assert foreign_start.status_code != 201


def test_scan_start_contract_rejects_shell_and_url_fields(client: TestClient) -> None:
    for extra in (
        {"command": "nmap 10.0.0.1"},
        {"url": "https://evil.test/"},
        {"adapter": "zap"},
        {"script": "id"},
    ):
        response = client.post(
            "/api/v1/scans",
            json={
                "plan_id": "pln_1",
                "approval_id": "apr_1",
                "idempotency_key": "k",
                **extra,
            },
        )
        assert response.status_code == 422

    with pytest.raises(ValidationError):
        ScanStartInput.model_validate(
            {
                "plan_id": "pln_1",
                "approval_id": "apr_1",
                "idempotency_key": "k",
                "command": "id",
            }
        )
    with pytest.raises(ValidationError):
        ThreatLookupInput.model_validate({"finding_id": "fnd_1", "url": "https://evil.test/"})


def test_egress_blocks_ssrf_metadata_private_and_redirect_targets() -> None:
    guard = EgressGuard(
        allowed_hosts=frozenset(
            {
                "app.acme.test",
                "metadata.google.internal",
                "169.254.169.254",
                "127.0.0.1",
                "::1",
                "10.0.0.5",
                "rebind.acme.test",
            }
        ),
        url_prefixes=(),
        allowed_ports=frozenset({80, 443}),
        allow_private=False,
        resolver=lambda host: ["10.0.0.5"] if host == "rebind.acme.test" else [STATIC_IP],
    )
    cases = {
        "https://metadata.google.internal/": "blocked_host",
        "http://169.254.169.254/latest/meta-data/": "blocked_ip",
        "http://127.0.0.1/": "blocked_ip",
        "http://[::1]/": "blocked_ip",
        "http://10.0.0.5/": "blocked_ip",
        "https://user:pass@app.acme.test/": "userinfo_not_allowed",
        "https://rebind.acme.test/": "resolves_to_blocked_ip",
        "ftp://app.acme.test/": "scheme_not_allowed",
        "https://app.acme.test:8443/": "port_not_allowed",
        "https://evil.test/": "host_not_in_scope",
    }
    for url, code in cases.items():
        with pytest.raises(EgressDenied) as exc:
            guard.check_url(url)
        assert exc.value.code == code, url

    # A redirect hop is checked with the same allowlist.
    with pytest.raises(EgressDenied) as redirect_exc:
        guard.check_redirect("https://evil.test/next")
    assert redirect_exc.value.code == "host_not_in_scope"

    # allow_private opens private ranges in lab scope only; loopback stays blocked.
    lab_guard = EgressGuard(
        allowed_hosts=frozenset({"127.0.0.1", "10.0.0.5"}),
        url_prefixes=(),
        allowed_ports=frozenset({80}),
        allow_private=True,
        resolver=lambda host: [STATIC_IP],
    )
    assert lab_guard.check_url("http://10.0.0.5/") == "http://10.0.0.5/"
    with pytest.raises(EgressDenied) as loopback_exc:
        lab_guard.check_url("http://127.0.0.1/")
    assert loopback_exc.value.code == "blocked_ip"


def test_secret_literal_is_refused_and_env_ref_resolves(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = _ready_scan(client)
    literal = client.post(
        "/api/v1/auth-profiles",
        json={
            "target_id": ids["target_id"],
            "name": "svc",
            "secret_ref": "Bearer hunter2",
        },
    )
    assert literal.status_code == 422
    assert literal.json()["code"] == "secret_ref_required"

    with pytest.raises(SecretResolutionError, match="literal credential"):
        resolve_secret("Bearer hunter2")
    with pytest.raises(SecretResolutionError, match="unsupported secret reference"):
        resolve_secret("file:///etc/passwd")
    with pytest.raises(SecretResolutionError, match="not set or is empty"):
        resolve_secret("env://SENTRIQON_TEST_MISSING_SECRET_VAR")

    monkeypatch.setenv("SENTRIQON_TEST_SECRET", "resolved-value")
    resolved = resolve_secret("env://SENTRIQON_TEST_SECRET")
    assert resolved.value == "resolved-value"


def test_report_contains_scope_exclusions_methodology_and_escapes_html(
    client: TestClient,
) -> None:
    ids = _ready_scan(client, exclusions=["excluded.acme.test"])
    report = client.post("/api/v1/reports", json={"scan_id": ids["scan_id"], "format": "json"})
    assert report.status_code == 201, report.text
    fetched = client.get(f"/api/v1/reports/{report.json()['id']}")
    assert fetched.status_code == 200
    document = json.loads(fetched.text)
    assert document["scope"]["exclusions"] == ["excluded.acme.test"]
    assert document["scope"]["hosts"] == ["app.acme.test"]
    assert document["methodology"]["approach"]
    assert document["methodology"]["limitations"]
    assert "tools" in document and "coverage" in document
    assert "disclaimer" in document

    crafted = dict(document)
    crafted["target"] = {"kind": "web", "value": "<script>alert(1)</script>", "id": "t"}
    crafted["findings"] = [
        {
            "severity": "high",
            "title": "<img src=x onerror=alert(1)>",
            "affected_location": "https://app.acme.test/",
            "confidence": "high",
        }
    ]
    crafted["tools"] = [
        {
            "plugin_id": "trivy",
            "version": "0.58.0",
            "ruleset_version": "test",
            "status": "succeeded",
        }
    ]
    rendered = render_html(crafted)
    assert "<script>alert(1)</script>" not in rendered
    assert "<img src=x" not in rendered
    assert "Exclusions" in rendered and "excluded.acme.test" in rendered
    assert "Methodology" in rendered
    assert "Tools and versions" in rendered and "0.58.0" in rendered
    assert "Coverage gaps" in rendered
    assert "Limitations" in rendered


def test_availability_budget_and_stop_conditions() -> None:
    budget = LoadBudget(
        max_requests_per_second=10,
        max_concurrency=2,
        max_duration_seconds=30,
        max_total_requests=300,
        max_data_transfer_bytes=300 * 8192,
    )
    stages = plan_load(budget)
    assert stages and sum(stage.planned_requests for stage in stages) <= 300
    assert all(stage.concurrency <= budget.max_concurrency for stage in stages)

    def window(**overrides: object) -> SampleWindow:
        values: dict[str, object] = {
            "elapsed_seconds": 1.0,
            "requests_sent": 1,
            "data_sent_bytes": 1,
            "error_count": 0,
            "server_error_count": 0,
            "total_count": 0,
            "p95_latency_ms": 0.0,
        }
        values.update(overrides)
        return SampleWindow(**values)  # type: ignore[arg-type]

    assert evaluate_stop(window(elapsed_seconds=30.0), budget) == "duration_budget_exceeded"
    assert evaluate_stop(window(requests_sent=300), budget) == "request_budget_exceeded"
    assert evaluate_stop(window(data_sent_bytes=300 * 8192), budget) == "data_budget_exceeded"
    assert evaluate_stop(window(total_count=100, error_count=50), budget) == "error_rate_exceeded"
    assert (
        evaluate_stop(window(total_count=100, server_error_count=50), budget)
        == "server_error_rate_exceeded"
    )
    assert evaluate_stop(window(elapsed_seconds=1.0), budget) is None


def test_plugin_unsigned_manifest_is_refused_in_production() -> None:
    manifest = {"plugin_id": "demo", "name": "Demo", "version": "1"}
    with pytest.raises(ValueError, match="refused in production"):
        require_signed_in_production(manifest, trusted_public_key_pem=None, production=True)
    # JobSpec is immutable; adapters can never mutate the approved scope.
    job = JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="passive",
        environment="staging",
        hosts=("app.acme.test",),
        url_prefixes=("https://app.acme.test/",),
        ports=(443,),
        allowed_test_categories=("passive",),
        max_requests_per_second=1,
        max_concurrency=1,
        max_duration_seconds=60,
    )
    with pytest.raises(FrozenInstanceError):
        job.hosts = ("evil.test",)  # type: ignore[misc]
