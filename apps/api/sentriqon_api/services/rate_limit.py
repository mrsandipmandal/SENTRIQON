"""Per-minute scan start rate limit (Phase 10, §16.1).

Bounded lab slice. The monthly quota in ``services/quotas.py`` caps total
scans per month. This module adds a second, tighter limit: at most
``max_scan_starts_per_minute`` new scans per tenant per UTC minute.

Rules:

- The check runs in ``start_scan`` after every gate check and after the
  idempotency replay return, beside the monthly quota. A replay uses no
  slot. A refused (gate-failing) request reveals nothing about the rate.
- A tenant with the limit None has no cap. The limit only refuses more;
  it never turns a refusal into an allow.
- The count is over scans created in the current UTC minute. The tenant
  row is locked with ``with_for_update()`` first (PostgreSQL only; SQLite
  ignores it), so concurrent starts for this tenant queue instead of both
  passing.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import Scan, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation

MIN_PER_MINUTE = 1
MAX_PER_MINUTE = 10_000


def minute_window(now: datetime) -> tuple[datetime, datetime]:
    """Return [start of this UTC minute, start of the next)."""
    moment = as_utc(now)
    start = moment.replace(second=0, microsecond=0)
    return start, start + timedelta(minutes=1)


def _get_tenant(session: Session, tenant_id: str) -> Tenant:
    tenant = session.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None:
        raise NotFound("tenant not found")
    return tenant


def rate_limit_status(
    session: Session, *, tenant_id: str, now: datetime | None = None
) -> dict[str, object]:
    """Return this tenant's per-minute scan-start usage. Read-only."""
    tenant = _get_tenant(session, tenant_id)
    moment = now or datetime.now(UTC)
    start, end = minute_window(moment)
    used = session.scalar(
        select(func.count(Scan.id)).where(
            Scan.tenant_id == tenant_id, Scan.created_at >= start, Scan.created_at < end
        )
    )
    used_count = int(used or 0)
    cap = tenant.max_scans_per_minute
    return {
        "tenant_id": tenant.id,
        "max_scans_per_minute": cap,
        "scans_used_this_minute": used_count,
        "scans_remaining_this_minute": None if cap is None else max(cap - used_count, 0),
        "period_start": start.isoformat(),
    }


def set_per_minute_cap(session: Session, *, tenant_id: str, actor: str, cap: int | None) -> Tenant:
    """Set or clear (None) the per-minute scan-start cap for this tenant."""
    if cap is not None and not (MIN_PER_MINUTE <= cap <= MAX_PER_MINUTE):
        raise PolicyViolation(
            "invalid_rate_limit",
            f"max_scans_per_minute must be between {MIN_PER_MINUTE} and {MAX_PER_MINUTE}",
            status_code=400,
        )
    tenant = _get_tenant(session, tenant_id)
    tenant.max_scans_per_minute = cap
    session.flush()
    from sentriqon_api.services import audit  # noqa: PLC0415 - avoid cycle at import

    audit.record(
        session,
        tenant_id=tenant.id,
        actor=actor,
        action="tenant.rate_limit.set",
        object_type="tenant",
        object_id=tenant.id,
        detail={"max_scans_per_minute": cap},
    )
    return tenant


def check_scan_rate(session: Session, *, tenant_id: str, now: datetime) -> None:
    """Refuse a new scan when this tenant reached its per-minute cap.

    Locks the tenant row first, so concurrent starts queue here.
    """
    stmt = select(Tenant).where(Tenant.id == tenant_id).with_for_update()
    tenant = session.scalar(stmt)
    if tenant is None:
        raise NotFound("tenant not found")
    cap = tenant.max_scans_per_minute
    if cap is None:
        return
    start, end = minute_window(now)
    used = session.scalar(
        select(func.count(Scan.id)).where(
            Scan.tenant_id == tenant_id, Scan.created_at >= start, Scan.created_at < end
        )
    )
    used_count = int(used or 0)
    if used_count >= cap:
        raise PolicyViolation(
            "rate_limit_exceeded",
            "per-minute scan start limit reached for this tenant",
            status_code=429,
        )
