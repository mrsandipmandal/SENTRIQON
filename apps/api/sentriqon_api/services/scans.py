"""Scan lifecycle with the Phase 1 enforcement gate.

The single most important function here is :func:`start_scan`. It refuses to
create a scan unless the target is verified, the scope is valid, and a current
human approval exists (spec §22 Phase 1 exit criteria).
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Scan
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import approvals, audit, quotas, rate_limit
from sentriqon_api.services.scopes import active_authorization, get_scope, scope_is_active
from sentriqon_api.services.targets import get_target


def start_scan(
    session: Session,
    *,
    tenant_id: str,
    plan_id: str,
    approval_id: str,
    idempotency_key: str,
    actor: str,
) -> tuple[Scan, bool]:
    """Create a scan if and only if every gate passes.

    Returns ``(scan, created)``. Replaying the same idempotency key returns the
    original scan with ``created=False``.
    """
    now = utcnow()

    existing = session.scalar(
        select(Scan).where(Scan.tenant_id == tenant_id, Scan.idempotency_key == idempotency_key)
    )
    if existing is not None:
        return existing, False

    plan = approvals.get_plan(session, tenant_id=tenant_id, plan_id=plan_id)
    if plan.status != "approved":
        raise PolicyViolation("plan_not_approved", "scan plan is not approved", status_code=409)

    target = get_target(session, tenant_id=tenant_id, target_id=plan.target_id)
    if target.verification_status != "verified":
        raise PolicyViolation(
            "target_not_verified", "target ownership has not been verified", status_code=409
        )

    scope = get_scope(session, tenant_id=tenant_id, scope_id=plan.scope_id)
    if scope.target_id != plan.target_id:
        raise PolicyViolation(
            "scope_target_mismatch", "scope does not belong to the plan target", status_code=409
        )
    if not scope_is_active(scope, now):
        raise PolicyViolation("scope_invalid", "scope is expired or inactive", status_code=409)

    approval = approvals.get_approval(session, tenant_id=tenant_id, approval_id=approval_id)
    if not approvals.approval_is_valid(approval, plan_id=plan.id, scope_id=scope.id, now=now):
        raise PolicyViolation(
            "approval_invalid", "approval is expired, mismatched or not granted", status_code=409
        )

    if active_authorization(session, tenant_id=tenant_id, target_id=target.id, now=now) is None:
        raise PolicyViolation(
            "authorization_missing",
            "no active engagement authorization for this target",
            status_code=403,
        )

    # Quota runs last, after every gate check above and after the idempotent
    # replay return. A replay therefore uses no quota, and a refused request
    # reveals nothing about quota state. Quota only refuses; never allows.
    quotas.check_scan_quota(session, tenant_id=tenant_id, now=now)
    # Per-minute start limit runs beside the monthly quota, same position:
    # after the gate and the replay return. See services/rate_limit.py.
    rate_limit.check_scan_rate(session, tenant_id=tenant_id, now=now)

    scan = Scan(
        tenant_id=tenant_id,
        plan_id=plan.id,
        approval_id=approval.id,
        status="queued",
        idempotency_key=idempotency_key,
    )
    session.add(scan)
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="scan.start",
        object_type="scan",
        object_id=scan.id,
        detail={"plan_id": plan.id, "approval_id": approval.id, "scope_id": scope.id},
    )
    return scan, True


def get_scan(session: Session, *, tenant_id: str, scan_id: str) -> Scan:
    scan = session.scalar(select(Scan).where(Scan.id == scan_id, Scan.tenant_id == tenant_id))
    if scan is None:
        raise NotFound("scan not found")
    return scan


def cancel_scan(session: Session, *, tenant_id: str, scan_id: str, actor: str) -> Scan:
    scan = get_scan(session, tenant_id=tenant_id, scan_id=scan_id)
    if scan.status in {"queued", "running"}:
        scan.status = "cancelled"
        audit.record(
            session,
            tenant_id=tenant_id,
            actor=actor,
            action="scan.cancel",
            object_type="scan",
            object_id=scan.id,
        )
        session.flush()
    return scan
