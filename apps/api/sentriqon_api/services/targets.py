"""Target registry and ownership verification (spec §8.1)."""

from __future__ import annotations

import hmac
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Target
from sentriqon_api.errors import NotFound, PolicyViolation


def register_target(session: Session, *, tenant_id: str, kind: str, value: str) -> Target:
    target = Target(
        tenant_id=tenant_id,
        kind=kind,
        value=value,
        verification_status="pending",
        verification_token=secrets.token_urlsafe(24),
    )
    session.add(target)
    session.flush()
    return target


def get_target(session: Session, *, tenant_id: str, target_id: str) -> Target:
    target = session.scalar(
        select(Target).where(Target.id == target_id, Target.tenant_id == tenant_id)
    )
    if target is None:
        raise NotFound("target not found")
    return target


def list_targets(session: Session, *, tenant_id: str) -> list[Target]:
    return list(
        session.scalars(
            select(Target).where(Target.tenant_id == tenant_id).order_by(Target.created_at)
        )
    )


def verify_target(
    session: Session, *, tenant_id: str, target_id: str, observed_token: str
) -> Target:
    """Complete an ownership challenge.

    Phase 1 compares a challenge token supplied out-of-band (the DNS TXT / HTTP
    meta-token check is the transport for that token). Ownership is necessary
    but not sufficient: a scan also needs scope and an authorization record.
    """
    target = get_target(session, tenant_id=tenant_id, target_id=target_id)
    if not hmac.compare_digest(observed_token, target.verification_token):
        raise PolicyViolation(
            "ownership_verification_failed",
            "the supplied challenge token does not match",
            status_code=400,
        )
    target.verification_status = "verified"
    target.verified_at = utcnow()
    session.flush()
    return target
