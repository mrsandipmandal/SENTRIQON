"""Engine/session helpers.

SQLite is used for tests and local development; PostgreSQL is the production
system of record. ``create_app`` builds the engine so tests can inject their
own database URL.

PostgreSQL row-level security (ADR-0021): every tenant-owned table has a
``tenant_isolation`` policy keyed on the transaction-local setting
``app.current_tenant``. ``set_tenant`` binds one tenant to the current
transaction; the API sets it after authentication and the worker sets it
per scan. Connections must use a role that is not the table owner and not
a superuser, or PostgreSQL bypasses the policies by design.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

TENANT_SETTING = "app.current_tenant"
API_KEY_LOOKUP_SETTING = "app.api_key_lookup"


def set_tenant(session: Session, tenant_id: str | None) -> None:
    """Bind ``tenant_id`` to this transaction for PostgreSQL RLS.

    Uses ``set_config(..., true)`` (transaction-local), so the value ends
    at commit or rollback and never leaks to the next request on a pooled
    connection. ``None`` or an empty string clears the setting; with no
    tenant set, RLS hides every tenant row (fail closed). On SQLite this
    is a no-op: there is no RLS, and isolation stays in the service layer.

    The session must not be mid-transaction on a lazy checkout: with
    ``pool_pre_ping`` the first checkout pings the pooled connection,
    and psycopg refuses to flip ``autocommit`` while the connection is
    still in transaction (``INTRANS``). Callers therefore bind the
    tenant first thing on a fresh session (API: ``authenticated_session``;
    worker: ``run_scan`` before any read), or in a new session after a
    commit. A reused session after commit must be closed and reopened.
    """
    if session.get_bind().dialect.name != "postgresql":
        return
    session.execute(
        text("SELECT set_config(:name, :value, true)"),
        {"name": TENANT_SETTING, "value": tenant_id or ""},
    )


def set_api_key_lookup(session: Session, lookup_id: str) -> None:
    """Bind the API-key lookup id for PostgreSQL RLS (ADR-0026).

    The ``api_credentials`` lookup happens before a tenant is known. The
    ``api_key_lookup`` policy exposes only the credential row whose
    ``lookup_id`` matches this transaction-local setting; an empty setting
    matches no row (fail closed). The key hash check still verifies the
    caller. No-op on SQLite.
    """
    if session.get_bind().dialect.name != "postgresql":
        return
    session.execute(
        text("SELECT set_config(:name, :value, true)"),
        {"name": API_KEY_LOOKUP_SETTING, "value": lookup_id or ""},
    )


def _reset_tenant_on_checkin(dbapi_connection: object, _record: object) -> None:
    """Clear the tenant setting when a connection returns to the pool.

    ``set_config(..., true)`` already ends at transaction close; this runs
    on check-in as a second guard so a pooled connection can never carry a
    tenant into an unrelated transaction. The RESET must be followed by a
    rollback: on a psycopg connection (autocommit off) the RESET opens an
    implicit transaction, and the next checkout's pool ping (flipping
    autocommit) then fails with "connection in transaction status
    INTRANS". The rollback ends that empty transaction; the session-level
    setting is already cleared.
    """
    cursor = None
    try:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("RESET app.current_tenant")
        cursor.execute("RESET app.api_key_lookup")
        cursor.close()
        cursor = None
        dbapi_connection.rollback()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - a reset failure must not break checkout
        logging.getLogger(__name__).debug("tenant reset on checkin failed", exc_info=True)
    finally:
        if cursor is not None:
            cursor.close()


def make_engine(database_url: str) -> Engine:
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in database_url or database_url.rstrip("/") == "sqlite:":
            kwargs["poolclass"] = StaticPool
    engine = create_engine(database_url, **kwargs)
    if database_url.startswith("postgresql"):
        event.listen(engine.pool, "checkin", _reset_tenant_on_checkin)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def iter_session(factory: sessionmaker[Session]) -> Iterator[Session]:
    session = factory()
    try:
        yield session
    finally:
        session.close()
