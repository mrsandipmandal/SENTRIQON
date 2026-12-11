"""Tenant quotas and API-key rotation (Phase 10, sections 16.1, 16.2, 22).

Bounded offline slice only. No billing charge, no SSO, no Local Agent.

Rules:
- Quota counts scans created in the current UTC month for this tenant.
  The check runs in start_scan AFTER the idempotency check (a replay uses
  no quota) and AFTER plan/target/scope/approval/authorization checks.
  Because replay exits first, checking quota before the gate would leak
  the quota state through refused requests; the order matters.
- A tenant with max_scans_per_month None has no cap. Quota never turns a
  refusal into an allow; it only refuses more.
- Rotation creates a new credential and revokes the old one in one call.
  Revocation is a timestamp; the row stays for audit. Plaintext keys are
  returned once and never stored. Every change writes an audit event.
- Every query filters by tenant_id. Cross-tenant ids raise NotFound (404).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc, utcnow
from sentriqon_api.db.models import ApiCredential, Scan, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import audit
from sentriqon_api.services.identity import issue_credential

MIN_MONTHLY_SCANS = 1
MAX_MONTHLY_SCANS = 100_000


def month_window(now: datetime) -> tuple[datetime, datetime]:
    """Return [first instant of month, first instant of next month) in UTC."""
    start_now = as_utc(now)
    start = start_now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        end = start.replace(year=start.year + 1, month=1)
    else:
        end = start.replace(month=start.month + 1)
    return start, end


def _get_tenant(session: Session, tenant_id: str) -> Tenant:
    tenant = session.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None:
        raise NotFound("tenant not found")
    return tenant


def _count_scans(session: Session, *, tenant_id: str, start: datetime, end: datetime) -> int:
    count = session.scalar(
        select(func.count(Scan.id)).where(
            Scan.tenant_id == tenant_id, Scan.created_at >= start, Scan.created_at < end
        )
    )
    return int(count or 0)


def quota_status(
    session: Session, *, tenant_id: str, now: datetime | None = None
) -> dict[str, object]:
    """Return this tenant's monthly scan quota usage. Read-only."""
    tenant = _get_tenant(session, tenant_id)
    moment = now or datetime.now(UTC)
    start, end = month_window(moment)
    used = _count_scans(session, tenant_id=tenant_id, start=start, end=end)
    cap = tenant.max_scans_per_month
    return {
        "tenant_id": tenant.id,
        "max_scans_per_month": cap,
        "scans_used": used,
        "scans_remaining": None if cap is None else max(cap - used, 0),
        "period_start": start.isoformat(),
    }


def set_monthly_scan_cap(
    session: Session, *, tenant_id: str, actor: str, cap: int | None
) -> Tenant:
    """Set or clear (None) the monthly scan cap for this tenant."""
    if cap is not None and not (MIN_MONTHLY_SCANS <= cap <= MAX_MONTHLY_SCANS):
        raise PolicyViolation(
            "invalid_quota",
            f"max_scans_per_month must be between {MIN_MONTHLY_SCANS} and {MAX_MONTHLY_SCANS}",
            status_code=400,
        )
    tenant = _get_tenant(session, tenant_id)
    tenant.max_scans_per_month = cap
    session.flush()
    audit.record(
        session,
        tenant_id=tenant.id,
        actor=actor,
        action="tenant.quota.set",
        object_type="tenant",
        object_id=tenant.id,
        detail={"max_scans_per_month": cap},
    )
    return tenant


def check_scan_quota(session: Session, *, tenant_id: str, now: datetime) -> None:
    """Refuse a new scan when this tenant reached its monthly cap.

    Locks the tenant row first, so concurrent starts for this tenant queue
    here instead of both passing. Callers must commit promptly; the lock
    is released at commit or rollback.
    """
    # Lock the tenant row to commit. Concurrent starts for this tenant
    # queue here, so the count below sees earlier committed scans.
    # SQLite ignores the clause and admits one writer at a time.
    stmt = select(Tenant).where(Tenant.id == tenant_id).with_for_update()
    tenant = session.scalar(stmt)
    if tenant is None:
        raise NotFound("tenant not found")
    cap = tenant.max_scans_per_month
    if cap is None:
        return
    start, end = month_window(now)
    used = _count_scans(session, tenant_id=tenant_id, start=start, end=end)
    if used >= cap:
        raise PolicyViolation(
            "quota_exceeded",
            "monthly scan quota reached for this tenant",
            status_code=429,
        )


def _get_credential(session: Session, *, tenant_id: str, credential_id: str) -> ApiCredential:
    credential = session.scalar(
        select(ApiCredential).where(
            ApiCredential.id == credential_id, ApiCredential.tenant_id == tenant_id
        )
    )
    if credential is None:
        raise NotFound("credential not found")
    return credential


def rotate_credential(
    session: Session, *, tenant_id: str, credential_id: str, actor: str
) -> tuple[ApiCredential, str]:
    """Issue a replacement key for the same user/role and revoke the old one.

    Returns ``(new_record, plaintext_once)``. The old key stops working at
    once. Rotating an already revoked key is refused.
    """
    old = _get_credential(session, tenant_id=tenant_id, credential_id=credential_id)
    if old.revoked_at is not None:
        raise PolicyViolation(
            "credential_revoked", "credential is already revoked", status_code=400
        )
    new_record, plaintext = issue_credential(
        session, tenant_id=tenant_id, user_id=old.user_id, role=old.role
    )
    old.revoked_at = utcnow()
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="credential.rotate",
        object_type="api_credential",
        object_id=new_record.id,
        detail={"replaced_credential_id": old.id},
    )
    return new_record, plaintext


def revoke_credential(
    session: Session, *, tenant_id: str, credential_id: str, actor: str
) -> ApiCredential:
    """Revoke one credential. Idempotent: a second revoke changes nothing."""
    credential = _get_credential(session, tenant_id=tenant_id, credential_id=credential_id)
    if credential.revoked_at is None:
        credential.revoked_at = utcnow()
        session.flush()
        audit.record(
            session,
            tenant_id=tenant_id,
            actor=actor,
            action="credential.revoke",
            object_type="api_credential",
            object_id=credential.id,
        )
    return credential
