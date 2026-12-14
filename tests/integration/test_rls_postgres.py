"""PostgreSQL RLS proof (ADR-0021).

Skipped unless ``SENTRIQON_TEST_POSTGRES_URL`` points at a disposable
PostgreSQL database whose owner can run migrations. The test migrates
a fresh database, inserts one tenant's target as the owner, then
connects as a non-owner role and proves:

- with no ``app.current_tenant`` set, zero rows are visible;
- with tenant B set, tenant A's row is invisible (no service filter);
- with tenant A set, exactly A's row is visible;
- an INSERT for tenant B while bound to A is refused by WITH CHECK.
"""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.session import make_engine, make_session_factory, set_tenant

URL = os.getenv("SENTRIQON_TEST_POSTGRES_URL", "")
APP_ROLE = os.getenv("SENTRIQON_TEST_APP_ROLE", "sentriqon_app")

pytestmark = pytest.mark.skipif(not URL, reason="set SENTRIQON_TEST_POSTGRES_URL for the RLS proof")


def _app_url(owner_url: str) -> str:
    # Rebuild the URL with the non-owner role (trust auth on the lab
    # instance; password auth deployments set it in the env value).
    from urllib.parse import urlparse, urlunparse

    parsed = urlparse(owner_url)
    netloc = f"{APP_ROLE}@{parsed.hostname or '127.0.0.1'}"
    if parsed.port:
        netloc += f":{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc))


def test_rls_hides_other_tenants_rows_without_service_filter() -> None:
    suffix = uuid.uuid4().hex[:8]
    tenant_a = f"ten_rlsa{suffix}"
    tenant_b = f"ten_rlsb{suffix}"
    target_id = f"tgt_rls{suffix}"

    upgrade_head(URL)
    owner = create_engine(URL)
    with Session(owner) as session:
        session.execute(text("DELETE FROM targets WHERE id = :tid"), {"tid": target_id})
        session.execute(
            text("INSERT INTO tenants (id, name, slug, created_at) VALUES (:t, :n, :s, now())"),
            {"t": tenant_a, "n": "A", "s": f"rls-a-{suffix}"},
        )
        session.execute(
            text("INSERT INTO tenants (id, name, slug, created_at) VALUES (:t, :n, :s, now())"),
            {"t": tenant_b, "n": "B", "s": f"rls-b-{suffix}"},
        )
        session.execute(
            text(
                "INSERT INTO targets (id, tenant_id, kind, value, verification_status, "
                "verification_token, created_at) VALUES (:id, :tid, 'web', "
                "'https://a.test', 'verified', 'tok', now())"
            ),
            {"id": target_id, "tid": tenant_a},
        )
        session.commit()

    app_engine = create_engine(_app_url(URL))
    try:
        with Session(app_engine) as session:
            # No tenant bound: fail closed, zero rows.
            rows = session.execute(text("SELECT id FROM targets")).scalars().all()
            assert rows == []
            # Bound to B: A's row stays invisible without any filter.
            set_tenant(session, tenant_b)
            rows = session.execute(text("SELECT id FROM targets")).scalars().all()
            assert rows == []
            # Bound to A: exactly A's row.
            set_tenant(session, tenant_a)
            rows = session.execute(text("SELECT id, tenant_id FROM targets")).all()
            assert [(r[0], r[1]) for r in rows] == [(target_id, tenant_a)]
            # WITH CHECK: inserting B's row while bound to A is refused.
            with pytest.raises(Exception):  # noqa: B017 - dialect-specific RLS error
                session.execute(
                    text(
                        "INSERT INTO targets (id, tenant_id, kind, value, "
                        "verification_status, verification_token, created_at) "
                        "VALUES (:id, :tid, 'web', 'https://b.test', 'verified', 'tok', now())"
                    ),
                    {"id": f"tgt_rlsx{suffix}", "tid": tenant_b},
                )
                session.flush()
            session.rollback()
    finally:
        app_engine.dispose()
        with Session(owner) as session:
            session.execute(text("DELETE FROM targets WHERE id = :tid"), {"tid": target_id})
            session.execute(
                text("DELETE FROM tenants WHERE id IN (:a, :b)"), {"a": tenant_a, "b": tenant_b}
            )
            session.commit()
        owner.dispose()


def test_pooled_connection_reusable_after_commit_with_tenant_reset() -> None:
    """Regression: checkin RESET must not strand the pooled connection.

    The pool checkin listener runs ``RESET app.current_tenant`` on a
    psycopg connection (autocommit off). Without ending that implicit
    transaction, the next checkout's pool ping (flipping autocommit)
    fails with "connection in transaction status INTRANS", so the
    second ``set_tenant`` on a reused pooled connection raised. The
    fix rolls back after the RESET (db/session.py).
    """
    suffix = uuid.uuid4().hex[:8]
    tenant_id = f"ten_pool{suffix}"
    upgrade_head(URL)
    engine = make_engine(_app_url(URL))
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            set_tenant(session, tenant_id)
            session.execute(text("SELECT 1"))
            session.commit()
        # Second checkout of the same pooled connection.
        with factory() as session:
            set_tenant(session, tenant_id)
            value = session.execute(
                text("SELECT current_setting('app.current_tenant', true)")
            ).scalar()
            assert value == tenant_id
    finally:
        engine.dispose()
