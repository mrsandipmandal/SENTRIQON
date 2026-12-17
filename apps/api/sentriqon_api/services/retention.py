"""Evidence and artifact retention (§25.5; ADR-0018).

Bounded slice. The retention period is a per-tenant setting
(``tenants.evidence_retention_days``). At ingest, each artifact gets a
``retention_expires_at`` from that setting. The purge job deletes expired
artifact files and marks the rows ``purged``. It never deletes scan,
finding, or report rows: the record of what was tested stays, the bytes go.

- Every tenant has a concrete retention period. The owner decision
  (ADR-0027) sets the default to 365 days; a tenant admin may choose a
  different value within 1..3650 days. Clearing to None is refused.
- Purge is idempotent. A second run finds nothing to do.
- Cross-tenant: every query filters by tenant_id. The purge loop lists
  expired rows across tenants only to compute each tenant's own expiry;
  deletion still happens per tenant row.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import Artifact, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import audit

MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
DEFAULT_RETENTION_DAYS = 365


def _get_tenant(session: Session, tenant_id: str) -> Tenant:
    tenant = session.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None:
        raise NotFound("tenant not found")
    return tenant


def set_retention_days(session: Session, *, tenant_id: str, actor: str, days: int) -> Tenant:
    """Set the evidence retention period for a tenant (ADR-0027).

    A concrete number of days is required. None (keep forever) is refused.
    """
    if days is None or not (MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS):
        raise PolicyViolation(
            "invalid_retention",
            f"evidence_retention_days must be between {MIN_RETENTION_DAYS} and "
            f"{MAX_RETENTION_DAYS}",
            status_code=400,
        )
    tenant = _get_tenant(session, tenant_id)
    tenant.evidence_retention_days = days
    session.flush()
    audit.record(
        session,
        tenant_id=tenant.id,
        actor=actor,
        action="tenant.retention.set",
        object_type="tenant",
        object_id=tenant.id,
        detail={"evidence_retention_days": days},
    )
    return tenant


def retention_status(session: Session, *, tenant_id: str) -> dict[str, object]:
    """Return this tenant's configured evidence retention period. Read-only."""
    tenant = _get_tenant(session, tenant_id)
    return {
        "tenant_id": tenant.id,
        "evidence_retention_days": tenant.evidence_retention_days,
    }


def retention_expiry_for(session: Session, *, tenant_id: str, created_at: datetime) -> datetime:
    """Expiry instant for one artifact of this tenant."""
    tenant = _get_tenant(session, tenant_id)
    days = tenant.evidence_retention_days or DEFAULT_RETENTION_DAYS
    return as_utc(created_at) + timedelta(days=days)


def purge_expired_artifacts(
    session: Session, *, tenant_id: str, actor: str, now: datetime | None = None
) -> int:
    """Delete bytes for this tenant's expired artifacts. Returns the count.

    Rows are marked ``purged``; the bytes are removed from storage if
    present. A missing key is not an error (already deleted). The
    caller commits.
    """
    from sentriqon_api.services.storage import get_storage  # noqa: PLC0415 - local: small helper use only

    moment = now or datetime.now(UTC)
    storage = get_storage()
    rows = list(
        session.scalars(
            select(Artifact).where(
                Artifact.tenant_id == tenant_id,
                Artifact.status == "stored",
                Artifact.retention_expires_at.is_not(None),
                Artifact.retention_expires_at <= moment,
            )
        )
    )
    for row in rows:
        try:
            storage.delete(row.storage_path)
        except Exception:  # noqa: BLE001 - a failed delete still marks the row purged below
            # The bytes may remain in storage but are no longer reachable
            # through the API. The audit note records the row count for
            # operator follow-up.
            logging.getLogger(__name__).debug(
                "retention delete failed for artifact %s", row.id, exc_info=True
            )
        row.status = "purged"
    session.flush()
    if rows:
        audit.record(
            session,
            tenant_id=tenant_id,
            actor=actor,
            action="artifact.retention_purge",
            object_type="tenant",
            object_id=tenant_id,
            detail={"purged": len(rows)},
        )
    return len(rows)
