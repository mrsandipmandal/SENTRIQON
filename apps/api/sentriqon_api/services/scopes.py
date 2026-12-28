"""Scope registry and validity checks (spec §8.2)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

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


def list_scopes(session: Session, *, tenant_id: str, target_id: str | None = None) -> list[Scope]:
    stmt = select(Scope).where(Scope.tenant_id == tenant_id)
    if target_id:
        stmt = stmt.where(Scope.target_id == target_id)
    return list(session.scalars(stmt.order_by(Scope.created_at)))


def _public_url(url: str) -> str:
    """Drop userinfo, query and fragment before echoing a checked URL."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not host:
        return ""
    if ":" in host:
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def check_scope_url(
    session: Session,
    *,
    tenant_id: str,
    url: str,
    scope_id: str | None = None,
    now: datetime | None = None,
    resolver: Callable[[str], list[str]] | None = None,
) -> dict[str, object]:
    """Run the egress guard on one URL without creating a plan or scan."""
    from sentriqon_api.scanning.egress import EgressDenied, EgressGuard

    moment = now or utcnow()
    if scope_id:
        candidates = [get_scope(session, tenant_id=tenant_id, scope_id=scope_id)]
    else:
        candidates = [
            scope
            for scope in list_scopes(session, tenant_id=tenant_id)
            if scope_is_active(scope, moment)
        ]
    public_url = _public_url(url)
    if not candidates:
        return {
            "url": public_url,
            "allowed": False,
            "scope_id": None,
            "code": "no_active_scope",
            "detail": "no active scope exists for this tenant",
        }
    first_denial: tuple[str, str, str | None] | None = None
    for scope in candidates:
        if not scope_is_active(scope, moment):
            if first_denial is None:
                first_denial = ("scope_inactive", "scope is expired or inactive", scope.id)
            continue
        guard = EgressGuard.from_scope(scope)
        if resolver is not None:
            guard = replace(guard, resolver=resolver)
        try:
            guard.check_url(url)
        except EgressDenied as exc:
            if first_denial is None:
                first_denial = (exc.code, exc.detail, scope.id)
            continue
        return {
            "url": public_url,
            "allowed": True,
            "scope_id": scope.id,
            "code": "allowed",
            "detail": "URL passes the egress guard for this scope",
        }
    code, detail, denied_scope = first_denial or (
        "host_not_in_scope",
        "URL is not allowed by any scope",
        None,
    )
    return {
        "url": public_url,
        "allowed": False,
        "scope_id": denied_scope,
        "code": code,
        "detail": detail,
    }
