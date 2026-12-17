"""Phase 10 end-to-end (bounded) flow: quota at the gate, key rotation.

No live target is contacted. Scans are queued rows only. The worker is
not run. Gate order proof: at the cap, a bad approval still gives the
gate error, not 429; a good request gives 429; a replay gives the old scan.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import ApiCredential, Scan, Tenant
from sentriqon_api.services import approvals, quotas, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _ready(session: Session, tenant_id: str) -> tuple[str, str, str, str]:
    """Return (scan_id, plan_id, approval_id, target_id) for a gated lab scan."""
    target = targets.register_target(session, tenant_id=tenant_id, kind="web", value="lab.test")
    targets.verify_target(
        session, tenant_id=tenant_id, target_id=target.id, observed_token=target.verification_token
    )
    scope = scopes.create_scope(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        hosts=["lab.test"],
        url_prefixes=[],
        ports=[],
        environment="lab",
        exclusions=[],
        allowed_test_categories=[],
        max_requests_per_second=10,
        max_concurrency=5,
        max_duration_seconds=600,
        approver_id="lead",
        expires_at=_future(),
    )
    attach_authorization(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        evidence_ref="lab://engagement",
        expires_at=_future(30),
    )
    plan = approvals.create_plan(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        scope_id=scope.id,
        profile="passive",
        environment="lab",
    )
    approval = approvals.approve_plan(
        session, tenant_id=tenant_id, plan_id=plan.id, approver_id="lead", expires_at=_future()
    )
    session.commit()
    scan, _created = start_scan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key=f"phase10-{uuid.uuid4()}",
        actor="analyst",
    )
    session.commit()
    return scan.id, plan.id, approval.id, target.id


def test_quota_blocks_new_scan_but_replay_and_gate_errors_win(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        scan_id, plan_id, approval_id, _target_id = _ready(session, tenant.id)
        quotas.set_monthly_scan_cap(session, tenant_id=tenant.id, actor="a", cap=1)
        session.commit()

        # Gate error wins over quota: bad approval id is refused by the gate.
        bad = client.post(
            "/api/v1/scans",
            json={
                "plan_id": plan_id,
                "approval_id": "apr_missing",
                "idempotency_key": "phase10-bad-1",
            },
        )
        assert bad.status_code == 404, bad.text

        # Good request at the cap: refused by quota.
        over = client.post(
            "/api/v1/scans",
            json={
                "plan_id": plan_id,
                "approval_id": approval_id,
                "idempotency_key": "phase10-over-1",
            },
        )
        assert over.status_code == 429, over.text
        assert "quota" in over.text.lower()

        # Replay of the first scan: no quota used, old scan returned.
        replay_key = session.scalar(select(Scan.idempotency_key).where(Scan.id == scan_id))
        assert replay_key
        replay = client.post(
            "/api/v1/scans",
            json={
                "plan_id": plan_id,
                "approval_id": approval_id,
                "idempotency_key": replay_key,
            },
        )
        assert replay.status_code == 200, replay.text
        assert replay.json()["id"] == scan_id

        # Quota status over HTTP.
        status = client.get("/api/v1/tenant/quota")
        assert status.status_code == 200, status.text
        body = status.json()
        assert body["max_scans_per_month"] == 1
        assert body["scans_used"] == 1
        assert body["scans_remaining"] == 0

        # Clear the cap: new scans pass again.
        cleared = client.put("/api/v1/tenant/quota", json={"max_scans_per_month": None})
        assert cleared.status_code == 200, cleared.text
        assert cleared.json()["max_scans_per_month"] is None


def test_retention_route_and_rate_limit_view(
    client: TestClient,
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    current = client.get("/api/v1/tenant/retention")
    assert current.status_code == 200, current.text
    # ADR-0027: concrete 365-day default, never empty.
    assert current.json()["evidence_retention_days"] == 365

    updated = client.put("/api/v1/tenant/retention", json={"evidence_retention_days": 30})
    assert updated.status_code == 200, updated.text
    assert updated.json()["tenant_id"] == tenant.id
    assert updated.json()["evidence_retention_days"] == 30

    # Clearing to keep forever is refused (ADR-0027).
    cleared = client.put("/api/v1/tenant/retention", json={"evidence_retention_days": None})
    assert cleared.status_code == 422, cleared.text
    still = client.get("/api/v1/tenant/retention")
    assert still.json()["evidence_retention_days"] == 30

    bad = client.put("/api/v1/tenant/retention", json={"evidence_retention_days": 0})
    assert bad.status_code == 422, bad.text

    # Rate-limit route is wired beside it.
    rl = client.get("/api/v1/tenant/rate-limit")
    assert rl.status_code == 200, rl.text
    assert rl.json()["max_scans_per_minute"] is None


def test_rotation_revokes_old_key(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, first_key = admin
    with session_factory() as session:
        cred = session.scalar(select(ApiCredential).where(ApiCredential.tenant_id == tenant.id))
        assert cred is not None
        cred_id = cred.id

    rotated = client.post(f"/api/v1/credentials/{cred_id}/rotate")
    assert rotated.status_code == 200, rotated.text
    new_key = rotated.json()["api_key"]
    assert new_key and new_key != first_key

    # Old key is dead at once.
    dead = client.get("/api/v1/tenant/quota", headers={"X-API-Key": first_key})
    assert dead.status_code == 401, dead.text

    # New key works.
    alive = client.get("/api/v1/tenant/quota", headers={"X-API-Key": new_key})
    assert alive.status_code == 200, alive.text


def test_revoke_blocks_key_and_non_admin_cannot_rotate(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    make_key,
) -> None:
    tenant, _ = admin
    _, analyst_key = make_key(tenant.id, "security_analyst")

    with session_factory() as session:
        cred, analyst_plain = quotas.issue_credential(
            session, tenant_id=tenant.id, user_id=None, role="security_analyst"
        )
        session.commit()
        victim_id = cred.id

    # Analyst (non-admin) cannot rotate.
    refused = client.post(
        f"/api/v1/credentials/{victim_id}/rotate", headers={"X-API-Key": analyst_key}
    )
    assert refused.status_code == 403, refused.text

    # Admin revokes; the key dies. Second revoke is a no-op success.
    gone = client.post(f"/api/v1/credentials/{victim_id}/revoke")
    assert gone.status_code == 200, gone.text
    again = client.post(f"/api/v1/credentials/{victim_id}/revoke")
    assert again.status_code == 200, again.text
    dead = client.get("/api/v1/tenant/quota", headers={"X-API-Key": analyst_plain})
    assert dead.status_code == 401, dead.text
