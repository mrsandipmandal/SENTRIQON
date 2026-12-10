"""Scope rules that keep private ranges out of scope unless it is a lab (§8.3)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Tenant
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.services import scopes, targets


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _target(session: Session, tenant_id: str) -> str:
    target = targets.register_target(
        session, tenant_id=tenant_id, kind="web", value="http://10.10.0.5"
    )
    return target.id


def _create(session: Session, tenant_id: str, target_id: str, **overrides: object) -> object:
    kwargs: dict[str, object] = {
        "tenant_id": tenant_id,
        "target_id": target_id,
        "hosts": ["10.10.0.5"],
        "url_prefixes": ["http://10.10.0.5"],
        "ports": [80],
        "environment": "lab",
        "exclusions": [],
        "allowed_test_categories": ["web"],
        "max_requests_per_second": 2,
        "max_concurrency": 1,
        "max_duration_seconds": 300,
        "approver_id": "lead",
        "expires_at": _future(),
        "allow_private": True,
    }
    kwargs.update(overrides)
    return scopes.create_scope(session, **kwargs)  # type: ignore[arg-type]


def test_lab_scope_may_opt_into_private_ranges(session: Session, admin: tuple[Tenant, str]) -> None:
    tenant, _ = admin
    scope = _create(session, tenant.id, _target(session, tenant.id))

    assert scope.allow_private is True


def test_private_ranges_are_refused_outside_lab(
    session: Session, admin: tuple[Tenant, str]
) -> None:
    tenant, _ = admin
    with pytest.raises(PolicyViolation) as exc:
        _create(session, tenant.id, _target(session, tenant.id), environment="production")

    assert exc.value.code == "private_scope_not_allowed"


def test_scope_requires_a_host_or_prefix(session: Session, admin: tuple[Tenant, str]) -> None:
    tenant, _ = admin
    with pytest.raises(PolicyViolation) as exc:
        _create(
            session,
            tenant.id,
            _target(session, tenant.id),
            hosts=[],
            url_prefixes=[],
        )

    assert exc.value.code == "empty_scope"


def test_guard_from_scope_carries_allow_private(
    session: Session, admin: tuple[Tenant, str]
) -> None:
    from sentriqon_api.scanning.egress import EgressGuard

    tenant, _ = admin
    scope = _create(session, tenant.id, _target(session, tenant.id))

    guard = EgressGuard.from_scope(scope)

    assert guard.allow_private is True
    assert guard.check_url("http://10.10.0.5/") == "http://10.10.0.5/"


def test_default_guard_still_blocks_private_addresses(
    session: Session, admin: tuple[Tenant, str]
) -> None:
    from sentriqon_api.scanning.egress import EgressDenied, EgressGuard

    tenant, _ = admin
    scope = _create(session, tenant.id, _target(session, tenant.id), allow_private=False)

    guard = EgressGuard.from_scope(scope)

    with pytest.raises(EgressDenied) as exc:
        guard.check_url("http://10.10.0.5/")
    assert exc.value.code == "blocked_ip"
