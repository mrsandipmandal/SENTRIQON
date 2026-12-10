"""The Phase 1 gate: no scan without verified target + valid scope + approval."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Tenant
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _past() -> datetime:
    return datetime.now(UTC) - timedelta(days=1)


def _prepare(
    session: Session, tenant_id: str, *, verified: bool = True
) -> tuple[str, str, str, str]:
    """Return (target_id, scope_id, plan_id, approval_id) for a ready target."""
    target = targets.register_target(
        session, tenant_id=tenant_id, kind="web", value="https://app.example.test"
    )
    if verified:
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
        hosts=["app.example.test"],
        url_prefixes=["https://app.example.test/"],
        ports=[443],
        environment="staging",
        exclusions=[],
        allowed_test_categories=["passive", "web"],
        max_requests_per_second=3,
        max_concurrency=2,
        max_duration_seconds=1800,
        approver_id="user_lead",
        expires_at=_future(),
    )
    attach_authorization(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        evidence_ref="sow://acme/2026-01",
        expires_at=_future(30),
    )
    plan = approvals.create_plan(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        scope_id=scope.id,
        profile="safe_active",
        environment="staging",
    )
    approval = approvals.approve_plan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approver_id="user_lead",
        expires_at=_future(),
    )
    return target.id, scope.id, plan.id, approval.id


def test_verified_scoped_approved_scan_is_created(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        _, _, plan_id, approval_id = _prepare(session, tenant.id)
        session.commit()

        scan, created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key="ticket-1",
            actor="user_analyst",
        )
        session.commit()

        assert created is True
        assert scan.status == "queued"


def test_unverified_target_is_refused(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        _, _, plan_id, approval_id = _prepare(session, tenant.id, verified=False)
        session.commit()

        with pytest.raises(PolicyViolation) as exc:
            start_scan(
                session,
                tenant_id=tenant.id,
                plan_id=plan_id,
                approval_id=approval_id,
                idempotency_key="ticket-2",
                actor="user_analyst",
            )
        assert exc.value.code == "target_not_verified"


def test_missing_authorization_is_refused(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        target = targets.register_target(
            session, tenant_id=tenant.id, kind="web", value="https://b.example.test"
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
            hosts=["b.example.test"],
            url_prefixes=[],
            ports=[443],
            environment="staging",
            exclusions=[],
            allowed_test_categories=[],
            max_requests_per_second=1,
            max_concurrency=1,
            max_duration_seconds=60,
            approver_id="lead",
            expires_at=_future(),
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="passive",
            environment="staging",
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        session.commit()

        with pytest.raises(PolicyViolation) as exc:
            start_scan(
                session,
                tenant_id=tenant.id,
                plan_id=plan.id,
                approval_id=approval.id,
                idempotency_key="ticket-3",
                actor="user_analyst",
            )
        assert exc.value.code == "authorization_missing"


def test_expired_scope_is_refused(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        target = targets.register_target(
            session, tenant_id=tenant.id, kind="web", value="https://c.example.test"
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
            hosts=["c.example.test"],
            url_prefixes=[],
            ports=[443],
            environment="staging",
            exclusions=[],
            allowed_test_categories=[],
            max_requests_per_second=1,
            max_concurrency=1,
            max_duration_seconds=60,
            approver_id="lead",
            expires_at=_past(),
        )
        attach_authorization(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            evidence_ref="sow://acme/old",
            expires_at=_future(),
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="passive",
            environment="staging",
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        session.commit()

        with pytest.raises(PolicyViolation) as exc:
            start_scan(
                session,
                tenant_id=tenant.id,
                plan_id=plan.id,
                approval_id=approval.id,
                idempotency_key="ticket-4",
                actor="user_analyst",
            )
        assert exc.value.code == "scope_invalid"


def test_idempotent_replay_does_not_duplicate(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        _, _, plan_id, approval_id = _prepare(session, tenant.id)
        session.commit()

        first, created_first = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key="same-key",
            actor="user_analyst",
        )
        session.commit()
        second, created_second = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key="same-key",
            actor="user_analyst",
        )

        assert created_first is True
        assert created_second is False
        assert first.id == second.id
