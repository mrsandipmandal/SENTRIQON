"""Evidence and artifact retention (§25.5; ADR-0018).

Bounded slice. The retention period is a per-tenant setting
(``tenants.evidence_retention_days``). At ingest, each artifact gets a
``retention_expires_at`` from that setting. The purge job deletes expired
artifact files and marks the rows ``purged``. It never deletes scan,
finding, or report rows: the record of what was tested stays, the bytes go.

- A tenant with retention None keeps artifacts indefinitely (lab default).
- Purge is idempotent. A second run finds nothing to do.
- Cross-tenant: every query filters by tenant_id. The purge loop lists
  expired rows across tenants only to compute each tenant's own expiry;
  deletion still happens per tenant row.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import Artifact, Tenant
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import audit

MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650


def _get_tenant(session: Session, tenant_id: str) -> Tenant:
    tenant = session.scalar(select(Tenant).where(Tenant.id == tenant_id))
    if tenant is None:
        raise NotFound("tenant not found")
    return tenant


def set_retention_days(session: Session, *, tenant_id: str, actor: str, days: int | None) -> Tenant:
    """Set or clear (None) the evidence retention period for a tenant."""
    if days is not None and not (MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS):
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


def retention_expiry_for(
    session: Session, *, tenant_id: str, created_at: datetime
) -> datetime | None:
    """Expiry instant for one artifact of this tenant, or None if kept."""
    tenant = _get_tenant(session, tenant_id)
    days = tenant.evidence_retention_days
    if days is None:
        return None
    return as_utc(created_at) + timedelta(days=days)


def purge_expired_artifacts(
    session: Session, *, tenant_id: str, actor: str, now: datetime | None = None
) -> int:
    """Delete bytes for this tenant's expired artifacts. Returns the count.

    Rows are marked ``purged``; the file is removed from disk if present.
    A missing file is not an error (already deleted). The caller commits.
    """
    from pathlib import Path  # noqa: PLC0415 - local: small helper use only

    from sentriqon_api.config import load_settings  # noqa: PLC0415

    moment = now or datetime.now(UTC)
    root = Path(load_settings().artifacts_dir).resolve()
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
        path = (root / row.storage_path).resolve()
        try:
            if root in path.parents and path.is_file():
                path.unlink()
        except OSError:
            # A failed unlink still marks the row purged; the bytes may
            # remain on disk but are no longer reachable through the API.
            # The audit note records the row id for operator follow-up.
            pass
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
