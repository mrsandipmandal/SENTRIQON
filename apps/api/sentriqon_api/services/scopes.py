"""Scope registry and validity checks (spec §8.2)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc, utcnow
from sentriqon_api.db.models import AuthorizationRecord, Scope
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services.targets import get_target

#: Private ranges stay out of scope unless the engagement is a lab. Loopback is
#: never allowed here: §8.3 requires the enrolled Local Agent for that.
_PRIVATE_ALLOWED_ENVIRONMENTS = frozenset({"lab", "local"})


def create_scope(
    session: Session,
    *,
    tenant_id: str,
    target_id: str,
    hosts: list[str],
    url_prefixes: list[str],
    ports: list[int],
    environment: str,
    exclusions: list[str],
    allowed_test_categories: list[str],
    max_requests_per_second: int,
    max_concurrency: int,
    max_duration_seconds: int,
    approver_id: str,
    expires_at: datetime,
    allow_private: bool = False,
) -> Scope:
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    if allow_private and environment not in _PRIVATE_ALLOWED_ENVIRONMENTS:
        raise PolicyViolation(
            "private_scope_not_allowed",
            "private address ranges may only be in scope for lab environments",
            status_code=409,
        )
    if not hosts and not url_prefixes:
        raise PolicyViolation(
            "empty_scope", "a scope must name at least one host or URL prefix", status_code=400
        )
    scope = Scope(
        tenant_id=tenant_id,
        target_id=target_id,
        hosts=hosts,
        url_prefixes=url_prefixes,
        ports=ports,
        environment=environment,
        exclusions=exclusions,
        allowed_test_categories=allowed_test_categories,
        max_requests_per_second=max_requests_per_second,
        max_concurrency=max_concurrency,
        max_duration_seconds=max_duration_seconds,
        allow_private=allow_private,
        approver_id=approver_id,
        expires_at=expires_at,
        status="active",
    )
    session.add(scope)
    session.flush()
    return scope


def get_scope(session: Session, *, tenant_id: str, scope_id: str) -> Scope:
    scope = session.scalar(select(Scope).where(Scope.id == scope_id, Scope.tenant_id == tenant_id))
    if scope is None:
        raise NotFound("scope not found")
    return scope


def attach_authorization(
    session: Session, *, tenant_id: str, target_id: str, evidence_ref: str, expires_at: datetime
) -> AuthorizationRecord:
    get_target(session, tenant_id=tenant_id, target_id=target_id)
    record = AuthorizationRecord(
        tenant_id=tenant_id,
        target_id=target_id,
        evidence_ref=evidence_ref,
        expires_at=expires_at,
    )
    session.add(record)
    session.flush()
    return record


def active_authorization(
    session: Session, *, tenant_id: str, target_id: str, now: datetime | None = None
) -> AuthorizationRecord | None:
    moment = now or utcnow()
    records = session.scalars(
        select(AuthorizationRecord).where(
            AuthorizationRecord.tenant_id == tenant_id,
            AuthorizationRecord.target_id == target_id,
        )
    )
    for record in records:
        if as_utc(record.expires_at) > moment:
            return record
    return None


def scope_is_active(scope: Scope, now: datetime | None = None) -> bool:
    moment = now or utcnow()
    return scope.status == "active" and as_utc(scope.expires_at) > moment
