"""Scan planning and human approval (spec §8, §22 Phase 1)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import Approval, ScanPlan
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.scanning import registry
from sentriqon_api.services import artifacts as artifacts_service
from sentriqon_api.services import inventory
from sentriqon_api.services.scopes import get_scope
from sentriqon_api.services.targets import get_target

# Profiles from spec §8.4. "passive" is the default.
PROFILES = frozenset(
    {
        "passive",
        "safe_active",
        "authenticated",
        "artifact_static",
        "lab_fuzz",
        "availability_controlled",
        "manual_assisted",
    }
)


def create_plan(
    session: Session,
    *,
    tenant_id: str,
    target_id: str,
    scope_id: str,
    profile: str,
    environment: str,
    adapter_ids: list[str] | None = None,
    auth_profile_id: str | None = None,
    artifact_ids: list[str] | None = None,
) -> ScanPlan:
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    scope = get_scope(session, tenant_id=tenant_id, scope_id=scope_id)
    if scope.target_id != target_id:
        raise PolicyViolation(
            "scope_target_mismatch",
            "scope does not belong to the supplied target",
            status_code=409,
        )
    if profile not in PROFILES:
        raise PolicyViolation("unknown_profile", f"unknown profile: {profile}", status_code=400)
    if profile == "authenticated":
        if not auth_profile_id:
            raise PolicyViolation(
                "auth_profile_required",
                "the authenticated profile requires an auth profile reference",
                status_code=409,
            )
        auth_profile = inventory.get_auth_profile(
            session, tenant_id=tenant_id, profile_id=auth_profile_id
        )
        if auth_profile.target_id != target_id:
            raise PolicyViolation(
                "auth_profile_target_mismatch",
                "auth profile belongs to a different target",
                status_code=409,
            )
    selected = list(adapter_ids or [])
    for plugin_id in selected:
        try:
            registry.get_adapter(plugin_id)
        except registry.UnknownAdapter as exc:
            raise PolicyViolation(
                "unknown_adapter", f"unknown adapter: {plugin_id}", status_code=400
            ) from exc

    attached = list(artifact_ids or [])
    for artifact_id in attached:
        artifact = artifacts_service.get_artifact(
            session, tenant_id=tenant_id, artifact_id=artifact_id
        )
        if artifact.target_id is not None and artifact.target_id != target_id:
            raise PolicyViolation(
                "artifact_target_mismatch",
                "artifact belongs to a different target",
                status_code=409,
            )
    if profile == "artifact_static" and not attached:
        raise PolicyViolation(
            "artifact_required",
            "the artifact_static profile requires at least one uploaded artifact",
            status_code=409,
        )

    plan = ScanPlan(
        tenant_id=tenant_id,
        target_id=target_id,
        scope_id=scope_id,
        profile=profile,
        environment=environment,
        adapter_ids=selected,
        artifact_ids=attached,
        auth_profile_id=auth_profile_id,
        status="awaiting_approval",
    )
    session.add(plan)
    session.flush()
    return plan


def get_plan(session: Session, *, tenant_id: str, plan_id: str) -> ScanPlan:
    plan = session.scalar(
        select(ScanPlan).where(ScanPlan.id == plan_id, ScanPlan.tenant_id == tenant_id)
    )
    if plan is None:
        raise NotFound("scan plan not found")
    return plan


def list_plans(session: Session, *, tenant_id: str, status: str | None = None) -> list[ScanPlan]:
    stmt = select(ScanPlan).where(ScanPlan.tenant_id == tenant_id)
    if status:
        stmt = stmt.where(ScanPlan.status == status)
    return list(session.scalars(stmt.order_by(ScanPlan.created_at)))


def get_approval(session: Session, *, tenant_id: str, approval_id: str) -> Approval:
    approval = session.scalar(
        select(Approval).where(Approval.id == approval_id, Approval.tenant_id == tenant_id)
    )
    if approval is None:
        raise NotFound("approval not found")
    return approval


def approve_plan(
    session: Session, *, tenant_id: str, plan_id: str, approver_id: str, expires_at: datetime
) -> Approval:
    plan = get_plan(session, tenant_id=tenant_id, plan_id=plan_id)
    if plan.status == "approved":
        existing = session.scalar(
            select(Approval).where(Approval.tenant_id == tenant_id, Approval.plan_id == plan.id)
        )
        if existing is not None:
            return existing
    plan.status = "approved"
    approval = Approval(
        tenant_id=tenant_id,
        plan_id=plan.id,
        scope_id=plan.scope_id,
        approver_id=approver_id,
        status="approved",
        expires_at=expires_at,
    )
    session.add(approval)
    session.flush()
    return approval


def approval_is_valid(approval: Approval, *, plan_id: str, scope_id: str, now: datetime) -> bool:
    return (
        approval.status == "approved"
        and approval.plan_id == plan_id
        and approval.scope_id == scope_id
        and as_utc(approval.expires_at) > now
    )
