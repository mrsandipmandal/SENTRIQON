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
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.session import make_engine, make_session_factory, set_tenant
from sentriqon_api.main import create_app
from sentriqon_api.services.identity import bootstrap_admin
from tests.conftest import auth_headers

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


def _future_iso(days: int = 7) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def test_api_requests_are_isolated_under_postgres_rls() -> None:
    """API over a non-owner role: two tenants cannot see each other's rows."""
    suffix = uuid.uuid4().hex[:8]
    upgrade_head(URL)
    owner = create_engine(URL)
    with Session(owner) as session:
        _tenant_a, key_a = bootstrap_admin(
            session,
            tenant_name=f"RLS A {suffix}",
            slug=f"rls-api-a-{suffix}",
            email=f"a-{suffix}@rls.test",
            display_name="RLS A",
            role="security_lead",
        )
        _tenant_b, key_b = bootstrap_admin(
            session,
            tenant_name=f"RLS B {suffix}",
            slug=f"rls-api-b-{suffix}",
            email=f"b-{suffix}@rls.test",
            display_name="RLS B",
            role="security_lead",
        )
        session.commit()
    owner.dispose()

    app = create_app(database_url=_app_url(URL), run_migrations=False)

    def create_flow(client: TestClient, key: str, host: str) -> tuple[str, str, str]:
        headers = auth_headers(key)
        target = client.post(
            "/api/v1/targets",
            json={"kind": "web", "value": f"https://{host}"},
            headers=headers,
        )
        assert target.status_code == 201, target.text
        target_id = target.json()["id"]
        verify = client.post(
            f"/api/v1/targets/{target_id}/verify",
            json={"observed_token": target.json()["verification_token"]},
            headers=headers,
        )
        assert verify.status_code == 200, verify.text
        scope = client.post(
            "/api/v1/scopes",
            json={
                "target_id": target_id,
                "hosts": [host],
                "url_prefixes": [f"https://{host}/"],
                "ports": [443],
                "environment": "staging",
                "exclusions": [],
                "allowed_test_categories": ["passive"],
                "max_requests_per_second": 2,
                "max_concurrency": 1,
                "max_duration_seconds": 300,
                "expires_at": _future_iso(),
            },
            headers=headers,
        )
        assert scope.status_code == 201, scope.text
        auth = client.post(
            "/api/v1/authorizations",
            json={
                "target_id": target_id,
                "evidence_ref": "sow://rls-api",
                "expires_at": _future_iso(30),
            },
            headers=headers,
        )
        assert auth.status_code == 201, auth.text
        plan = client.post(
            "/api/v1/scan-plans",
            json={
                "target_id": target_id,
                "scope_id": scope.json()["id"],
                "profile": "passive",
                "environment": "staging",
            },
            headers=headers,
        )
        assert plan.status_code == 201, plan.text
        plan_id = plan.json()["id"]
        approval = client.post(
            f"/api/v1/scan-plans/{plan_id}/approve",
            json={"expires_at": _future_iso()},
            headers=headers,
        )
        assert approval.status_code == 201, approval.text
        scan = client.post(
            "/api/v1/scans",
            json={
                "plan_id": plan_id,
                "approval_id": approval.json()["id"],
                "idempotency_key": f"rls-{suffix}-{host}",
            },
            headers=headers,
        )
        assert scan.status_code == 201, scan.text
        scan_id = scan.json()["id"]
        report = client.post(
            "/api/v1/reports", json={"scan_id": scan_id, "format": "json"}, headers=headers
        )
        assert report.status_code == 201, report.text
        return target_id, scan_id, report.json()["id"]

    with TestClient(app) as client:
        a_target, a_scan, a_report = create_flow(client, key_a, f"a-{suffix}.rls.test")
        b_target, b_scan, b_report = create_flow(client, key_b, f"b-{suffix}.rls.test")

        list_a = client.get("/api/v1/targets", headers=auth_headers(key_a))
        assert list_a.status_code == 200, list_a.text
        ids_a = {item["id"] for item in list_a.json()}
        assert a_target in ids_a
        assert b_target not in ids_a

        list_b = client.get("/api/v1/targets", headers=auth_headers(key_b))
        assert list_b.status_code == 200, list_b.text
        ids_b = {item["id"] for item in list_b.json()}
        assert b_target in ids_b
        assert a_target not in ids_b

        assert client.get(f"/api/v1/scans/{b_scan}", headers=auth_headers(key_a)).status_code == 404
        assert (
            client.get(f"/api/v1/reports/{b_report}", headers=auth_headers(key_a)).status_code
            == 404
        )
        assert client.get(f"/api/v1/scans/{a_scan}", headers=auth_headers(key_a)).status_code == 200
        assert (
            client.get(f"/api/v1/reports/{a_report}", headers=auth_headers(key_a)).status_code
            == 200
        )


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
