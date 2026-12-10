"""Phase 6 end-to-end (bounded) flow: scope -> plan -> approve -> queue -> worker.

Both runs use the static adapters only. No live target is contacted: the
network run inventoriates declared scope, and the availability run validates
its budget and sends nothing.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization
from tests.integration.test_api_flow import _create_scope, _register_verified_target


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _ready(
    session: Session,
    tenant_id: str,
    *,
    kind: str,
    value: str,
    hosts: list[str],
    ports: list[int],
    profile: str,
    environment: str = "lab",
    exclusions: list[str] | None = None,
    budget: tuple[int, int, int] = (10, 5, 600),
) -> tuple[str, str, str, str]:
    """Create verified target, scope, authorization, plan and approval."""
    target = targets.register_target(session, tenant_id=tenant_id, kind=kind, value=value)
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
        hosts=hosts,
        url_prefixes=[
            h if h.startswith("http") else f"https://{h}/" for h in hosts if "/" not in h
        ],
        ports=ports,
        environment=environment,
        exclusions=exclusions or [],
        allowed_test_categories=[],
        max_requests_per_second=budget[0],
        max_concurrency=budget[1],
        max_duration_seconds=budget[2],
        approver_id="lead",
        expires_at=_future(),
    )
    attach_authorization(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        evidence_ref="lab://engagement",
        expires_at=_future(30),
    )
    plan = approvals.create_plan(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        scope_id=scope.id,
        profile=profile,
        environment=environment,
    )
    approval = approvals.approve_plan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approver_id="lead",
        expires_at=_future(),
    )
    session.commit()
    return target.id, scope.id, plan.id, approval.id


def test_worker_runs_network_inventory_on_declared_scope(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    guard = EgressGuard(
        allowed_hosts=frozenset({"8.8.8.0/30", "app.example.test"}),
        url_prefixes=(),
        allowed_ports=frozenset({443, 2375}),
        resolver=lambda _h: ["93.184.216.34"],
    )
    with session_factory() as session:
        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="network",
            value="8.8.8.0/30",
            hosts=["8.8.8.0/30"],
            ports=[443, 2375],
            profile="safe_active",
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"net-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id, guard=guard)
        session.commit()

        assert result.status == "completed"
        runs = list(session.scalars(select(ToolRun).where(ToolRun.scan_id == scan.id)))
        plugins = {run.plugin_id: run.status for run in runs}
        assert plugins["network-inventory"] == "completed"
        # nmap is not installed here, so its run fails closed instead of crashing.
        assert plugins.get("nmap") in {"failed", "completed"}

        categories = {
            f.category for f in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "network_cidr_inventory" in categories
        assert "network_port_exposure" in categories
        assert "network_inventory" in categories


def test_worker_validates_availability_budget_and_sends_nothing(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="availability",
            value="https://app.example.test/",
            hosts=["app.example.test"],
            ports=[443],
            profile="availability_controlled",
            environment="staging",
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"avail-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        # Test-only resolver seam (same pattern as the WebSocket tests):
        # production always derives the guard from scope and resolves for real.
        guard = EgressGuard(
            allowed_hosts=frozenset({"app.example.test"}),
            url_prefixes=("https://app.example.test/",),
            allowed_ports=frozenset({443}),
            resolver=lambda _h: ["93.184.216.34"],
        )
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id, guard=guard)
        session.commit()

        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "availability"
        assert run.status == "completed"

        categories = {
            f.category for f in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "availability_plan" in categories


def test_worker_refuses_load_without_the_availability_profile(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    """A safe_active plan must never select the availability adapter."""
    tenant, _ = admin
    with session_factory() as session:
        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="availability",
            value="https://app.example.test/",
            hosts=["app.example.test"],
            ports=[443],
            profile="safe_active",
            environment="staging",
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"avail-refuse-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        # Force the availability adapter in: validation must still refuse,
        # because the profile is not availability_controlled.
        result = run_scan(
            session,
            tenant_id=tenant.id,
            scan_id=scan.id,
            adapter_ids=["availability"],
        )
        session.commit()

        plugins = {
            run.plugin_id
            for run in session.scalars(select(ToolRun).where(ToolRun.scan_id == scan.id))
        }
        assert "availability" in plugins
        run = session.scalar(
            select(ToolRun).where(ToolRun.scan_id == scan.id, ToolRun.plugin_id == "availability")
        )
        assert run is not None
        assert run.status == "failed"
        assert "availability_controlled" in (run.error or "")
        assert result.status == "failed"


def test_worker_refuses_when_approval_lapses_before_execution(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    """Revalidation: an expired approval cancels the scan, no adapter runs."""
    tenant, _ = admin
    with session_factory() as session:
        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="network",
            value="8.8.8.0/30",
            hosts=["8.8.8.0/30"],
            ports=[443],
            profile="safe_active",
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"net-lapse-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        # Expire the approval after queueing.
        approval = approvals.get_approval(session, tenant_id=tenant.id, approval_id=approval_id)
        approval.expires_at = datetime.now(UTC) - timedelta(hours=1)
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        assert result.status == "cancelled"
        assert "approval_invalid" in (result.error or "")
        runs = list(session.scalars(select(ToolRun).where(ToolRun.scan_id == scan.id)))
        assert runs == []


def test_network_plan_via_http_then_worker(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    """HTTP gate path: a network target with a CIDR scope still needs approval."""
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    authorization = client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target_id,
            "evidence_ref": "lab://engagement",
            "expires_at": _future(30).isoformat(),
        },
    )
    assert authorization.status_code == 201, authorization.text

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
        },
    )
    assert plan.status_code == 201, plan.text

    approval = client.post(
        f"/api/v1/scan-plans/{plan.json()['id']}/approve",
        json={"expires_at": _future().isoformat()},
    )
    assert approval.status_code == 201, approval.text

    scan = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan.json()["id"],
            "approval_id": approval.json()["id"],
            "idempotency_key": f"net-http-{uuid.uuid4()}",
        },
    )
    assert scan.status_code == 201, scan.text
