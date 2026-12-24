"""Shared test fixtures: isolated in-memory database and HTTP client."""

from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.base import Base
from sentriqon_api.db.models import Tenant
from sentriqon_api.db.session import make_engine, make_session_factory
from sentriqon_api.main import create_app
from sentriqon_api.services.identity import (
    add_membership,
    bootstrap_admin,
    create_user,
    issue_credential,
)


@pytest.fixture(autouse=True)
def host_tools_dir(monkeypatch: pytest.MonkeyPatch) -> str | None:
    """Clear any host SENTRIQON_TOOLS_DIR; return the host value for opt-in tests."""
    original = os.environ.get("SENTRIQON_TOOLS_DIR")
    monkeypatch.delenv("SENTRIQON_TOOLS_DIR", raising=False)
    return original


@pytest.fixture()
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture()
def session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """A service-layer session sharing the test database with the HTTP client."""
    with session_factory() as db:
        yield db


@pytest.fixture()
def admin(session_factory: sessionmaker[Session]) -> tuple[Tenant, str]:
    with session_factory() as session:
        tenant, key = bootstrap_admin(
            session,
            tenant_name="Acme",
            slug="acme",
            email="admin@acme.test",
            display_name="Acme Admin",
            role="security_lead",
        )
        session.commit()
        return tenant, key


@pytest.fixture()
def client(
    session_factory: sessionmaker[Session], admin: tuple[Tenant, str]
) -> Iterator[TestClient]:
    _, key = admin
    app = create_app(session_factory=session_factory)
    with TestClient(app) as test_client:
        test_client.headers["X-API-Key"] = key
        yield test_client


@pytest.fixture()
def make_key(
    session_factory: sessionmaker[Session],
) -> Callable[[str, str], tuple[str, str]]:
    """Create a user with ``role`` in ``tenant_id`` and return (user_id, api_key)."""

    def _make(tenant_id: str, role: str) -> tuple[str, str]:
        with session_factory() as session:
            suffix = secrets.token_hex(4)
            user = create_user(
                session,
                email=f"{role}-{suffix}@acme.test",
                display_name=f"{role} {suffix}",
            )
            add_membership(session, tenant_id=tenant_id, user_id=user.id, role=role)
            _, api_key = issue_credential(session, tenant_id=tenant_id, user_id=user.id, role=role)
            session.commit()
            return user.id, api_key

    return _make


def auth_headers(api_key: str) -> dict[str, str]:
    return {"X-API-Key": api_key}


def json_body(**kwargs: Any) -> dict[str, Any]:
    return dict(kwargs)
