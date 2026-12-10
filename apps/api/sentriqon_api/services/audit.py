"""Append-only audit trail (spec §16.4)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from sentriqon_api.db.models import AuditEvent


def record(
    session: Session,
    *,
    tenant_id: str,
    actor: str,
    action: str,
    object_type: str,
    object_id: str,
    detail: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        tenant_id=tenant_id,
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=object_id,
        detail=detail or {},
    )
    session.add(event)
    return event
