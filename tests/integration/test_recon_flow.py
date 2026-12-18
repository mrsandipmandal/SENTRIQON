"""Recon adapters through the scan-plan flow: plan -> approve -> queue -> worker."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import SandboxResult
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization
from tests.integration.test_api_flow import _create_scope, _register_verified_target

RECON_ADAPTERS = ["subfinder", "httpx", "naabu", "katana"]
_RECON_VERSIONS = {
    "subfinder": "2.6.6",
    "httpx": "1.6.9",
    "naabu": "2.3.1",
    "katana": "1.1.0",
}


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.lab.test"}),
        url_prefixes=("https://app.lab.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def _reports() -> dict[str, str]:
    return {
        "subfinder": '{"host":"app.lab.test","source":"lab-fixture"}\n',
        "httpx": '{"url":"https://app.lab.test/","status_code":200,"title":"Lab"}\n',
        "naabu": '{"host":"app.lab.test","port":443,"protocol":"tcp"}\n',
        "katana": (
            '{"request":{"method":"GET","endpoint":"https://app.lab.test/login"},'
            '"response":{"status_code":200}}\n'
        ),
    }


def test_plan_api_accepts_and_returns_recon_adapters(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    created = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": RECON_ADAPTERS,
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["adapter_ids"] == RECON_ADAPTERS

    bad = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": ["not-a-real-adapter"],
        },
    )
    assert bad.status_code == 400, bad.text
    assert "unknown_adapter" in bad.text


def test_worker_runs_only_the_recon_adapters_selected_by_the_plan(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, _ = admin
    reports = _reports()

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status",
        lambda pid: (f"/usr/bin/{pid}", _RECON_VERSIONS[pid]),
    )

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        out = argv[argv.index("-o") + 1]
        Path(out).write_text(reports[Path(argv[0]).name], encoding="utf-8")
        return SandboxResult(0, "", "", False)

    monkeypatch.setattr("sentriqon_api.scanning.adapters._recon.run_sandboxed", fake_run)

    with session_factory() as session:
        target = targets.register_target(
            session, tenant_id=tenant.id, kind="web", value="https://app.lab.test"
        )
        targets.verify_target(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            observed_token=target.verification_token,
        )
        scope = scopes.create_scope(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            hosts=["app.lab.test"],
            url_prefixes=["https://app.lab.test/"],
            ports=[443],
            environment="lab",
            exclusions=[],
            allowed_test_categories=["web"],
            max_requests_per_second=2,
            max_concurrency=1,
            max_duration_seconds=300,
            approver_id="lead",
            expires_at=_future(),
        )
        attach_authorization(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            evidence_ref="lab://authorization",
            expires_at=_future(30),
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="safe_active",
            environment="lab",
            adapter_ids=RECON_ADAPTERS,
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        scan, _ = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key="recon-flow-1",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id, guard=_guard())
        session.commit()

        assert result.status == "completed"
        runs = list(session.scalars(select(ToolRun).where(ToolRun.scan_id == scan.id)))
        assert {run.plugin_id for run in runs} == set(RECON_ADAPTERS)
        assert all(run.status == "completed" for run in runs)

        findings = list(session.scalars(select(Finding).where(Finding.scan_id == scan.id)))
        assert {finding.category for finding in findings} == {
            "recon_subdomain",
            "recon_live_host",
            "network_open_port",
            "recon_endpoint",
        }
        assert all(finding.tool_provenance["plugin_id"] in RECON_ADAPTERS for finding in findings)
