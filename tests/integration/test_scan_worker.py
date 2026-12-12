"""Phase 2 end-to-end: worker runs a lab adapter, findings persist, report builds."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import (
    Approval,
    AuthorizationRecord,
    Finding,
    FindingEvidence,
    Scan,
    Tenant,
    ToolRun,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.reports import generate_report
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, inventory, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.lab.test"}),
        url_prefixes=("https://app.lab.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def _ready_scan(session: Session, tenant_id: str, adapter_ids: list[str]) -> str:
    target = targets.register_target(
        session, tenant_id=tenant_id, kind="web", value="https://app.lab.test"
    )
    targets.verify_target(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        observed_token=target.verification_token,
    )
    scope = scopes.create_scope(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        hosts=["app.lab.test"],
        url_prefixes=["https://app.lab.test"],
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
        tenant_id=tenant_id,
        target_id=target.id,
        evidence_ref="lab://authorization",
        expires_at=_future(30),
    )
    plan = approvals.create_plan(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        scope_id=scope.id,
        profile="safe_active",
        environment="lab",
        adapter_ids=adapter_ids,
    )
    approval = approvals.approve_plan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approver_id="lead",
        expires_at=_future(),
    )
    scan, _ = start_scan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key="phase2-1",
        actor="analyst",
    )
    session.commit()
    return scan.id


def test_worker_produces_redacted_findings_and_report(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        scan_id = _ready_scan(session, tenant.id, ["mock-lab"])

        scan = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert scan.status == "completed"
        runs = list(session.scalars(select(ToolRun).where(ToolRun.scan_id == scan_id)))
        assert len(runs) == 1
        assert runs[0].status == "completed"
        assert runs[0].finding_count == 2

        findings = list(session.scalars(select(Finding).where(Finding.scan_id == scan_id)))
        assert len(findings) == 2
        assert {f.severity for f in findings} == {"medium", "low"}

        evidence = list(
            session.scalars(select(FindingEvidence).where(FindingEvidence.tenant_id == tenant.id))
        )
        joined = "\n".join(item.excerpt for item in evidence)
        assert "SECRET-TOKEN-123" not in joined
        assert "abc123" not in joined

        report = generate_report(
            session, tenant_id=tenant.id, scan_id=scan_id, report_format="json"
        )
        document = json.loads(report.content)
        assert document["summary"]["total"] == 2
        assert document["scan"]["status"] == "completed"
        assert "coverage" in document
        assert "cannot prove an application is secure" in document["disclaimer"]


def test_worker_marks_scan_failed_when_adapter_missing(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        scan_id = _ready_scan(session, tenant.id, ["zap"])
        # No ZAP binary in this environment: the adapter must fail safely.
        scan = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert scan.status == "failed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan_id))
        assert run is not None
        assert run.status == "failed"
        assert "NetworkToolBlocked" in (run.error or "") or "not installed" in (run.error or "")


def test_worker_refuses_scan_whose_approval_lapsed(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    """A queued scan must not execute if approval expires before the worker runs."""
    tenant, _ = admin
    with session_factory() as session:
        scan_id = _ready_scan(session, tenant.id, ["mock-lab"])
        scan = session.scalar(select(Scan).where(Scan.id == scan_id))
        assert scan is not None
        approval = session.scalar(select(Approval).where(Approval.id == scan.approval_id))
        assert approval is not None
        approval.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "cancelled"
        assert "approval_invalid" in (result.error or "")
        assert list(session.scalars(select(Finding).where(Finding.scan_id == scan_id))) == []


def test_worker_refuses_scan_when_authorization_is_gone(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        scan_id = _ready_scan(session, tenant.id, ["mock-lab"])
        for record in session.scalars(select(AuthorizationRecord)):
            session.delete(record)
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())

        assert result.status == "cancelled"
        assert "authorization_missing" in (result.error or "")


def test_html_report_renders_findings(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        scan_id = _ready_scan(session, tenant.id, ["mock-lab"])
        run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        report = generate_report(
            session, tenant_id=tenant.id, scan_id=scan_id, report_format="html"
        )

        assert report.format == "html"
        assert "<table" in report.content
        assert "Missing security headers" in report.content


def test_worker_fails_scan_when_secret_resolution_fails(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A bad secret reference ends the scan as failed, not stuck queued."""
    tenant, _ = admin
    monkeypatch.delenv("SQ_WORKER_SECRET", raising=False)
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
            url_prefixes=["https://app.lab.test"],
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
        profile = inventory.create_auth_profile(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            name="svc",
            secret_ref="env://SQ_WORKER_SECRET",  # noqa: S106 - a reference, not a literal secret
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="authenticated",
            environment="lab",
            adapter_ids=["mock-lab"],
            auth_profile_id=profile.id,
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
            idempotency_key="phase-secret-fail-1",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id, guard=_guard())
        session.commit()

        assert result.status == "failed"
        assert "SecretResolutionError" in (result.error or "")
        assert list(session.scalars(select(Finding).where(Finding.scan_id == scan.id))) == []
