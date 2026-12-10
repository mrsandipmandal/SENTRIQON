"""Phase 4 end-to-end: upload, plan, approve, queue, worker, findings, report."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.config import load_settings
from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import artifacts as artifacts_service
from tests.conftest import auth_headers
from tests.integration.test_api_flow import _create_scope, _register_verified_target
from tests.unit.test_artifacts import _apk


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _upload(client: TestClient, filename: str, data: bytes, **params: str) -> dict:
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": filename, **params},
        content=data,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_upload_plan_scan_worker_report_flow(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    target_id = _register_verified_target(client)
    artifact = _upload(client, "lab.apk", _apk(), target_id=target_id)

    assert artifact["kind"] == "apk"
    assert artifact["status"] == "stored"
    assert "storage_path" not in artifact

    scope_id = _create_scope(client, target_id)
    authorization = client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target_id,
            "evidence_ref": "lab://engagement",
            "expires_at": (_future(30)).isoformat(),
        },
    )
    assert authorization.status_code == 201, authorization.text

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "artifact_static",
            "environment": "lab",
            "artifact_ids": [artifact["id"]],
        },
    )
    assert plan.status_code == 201, plan.text
    assert plan.json()["artifact_ids"] == [artifact["id"]]

    approval = client.post(
        f"/api/v1/scan-plans/{plan.json()['id']}/approve",
        json={"expires_at": _future().isoformat()},
    )
    assert approval.status_code == 201, approval.text

    scan = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan.json()["id"],
            "approval_id": approval.json()["id"],
            "idempotency_key": f"artifact-{uuid.uuid4()}",
        },
    )
    assert scan.status_code == 201, scan.text

    denied = client.get("/api/v1/findings", params={"scan_id": scan.json()["id"]})
    assert denied.status_code == 200
    assert denied.json() == []


def test_worker_runs_mobile_static_on_the_stored_bytes(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    load_settings.cache_clear() if hasattr(load_settings, "cache_clear") else None
    tenant, _ = admin
    with session_factory() as session:
        stored = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="lab.apk", data=_apk()
        )
        session.commit()
        artifact = stored.artifact

        from sentriqon_api.services import approvals, scopes, targets
        from sentriqon_api.services.scans import start_scan
        from sentriqon_api.services.scopes import attach_authorization

        target = targets.register_target(
            session, tenant_id=tenant.id, kind="android", value=artifact.filename
        )
        targets.verify_target(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            observed_token=target.verification_token,
        )
        scope = scopes.create_scope(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            hosts=["lab.test"],
            url_prefixes=[],
            ports=[],
            environment="lab",
            exclusions=[],
            allowed_test_categories=["android"],
            max_requests_per_second=1,
            max_concurrency=1,
            max_duration_seconds=300,
            approver_id="lead",
            expires_at=_future(),
        )
        attach_authorization(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            evidence_ref="lab://engagement",
            expires_at=_future(30),
        )
        plan = approvals.create_plan(
            session,
            tenant_id=tenant.id,
            target_id=target.id,
            scope_id=scope.id,
            profile="artifact_static",
            environment="lab",
            artifact_ids=[artifact.id],
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        scan, _ = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key="artifact-worker-1",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "mobile-static"
        assert run.status == "completed"

        categories = {
            finding.category
            for finding in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "android_debuggable" in categories
        assert "artifact_inventory" in categories


def test_artifact_static_profile_requires_an_artifact(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "artifact_static",
            "environment": "lab",
        },
    )

    assert plan.status_code == 409
    assert plan.json()["code"] == "artifact_required"


def test_upload_rejects_a_non_package(client: TestClient) -> None:
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": "notes.txt"},
        content=b"not a zip",
        headers={"Content-Type": "application/octet-stream"},
    )

    assert response.status_code == 415
    assert response.json()["code"] == "unsupported_artifact"


def test_upload_rejects_a_kind_mismatch(client: TestClient) -> None:
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": "lab.apk", "kind": "ipa"},
        content=_apk(),
        headers={"Content-Type": "application/octet-stream"},
    )

    assert response.status_code == 422
    assert response.json()["code"] == "artifact_kind_mismatch"


def test_artifacts_are_tenant_isolated(
    client: TestClient,
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from sentriqon_api.services.identity import bootstrap_admin

    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    artifact = _upload(client, "lab.apk", _apk())
    with session_factory() as session:
        _, other_key = bootstrap_admin(
            session,
            tenant_name="Globex",
            slug="globex-artifacts",
            email="admin@globex-artifacts.test",
            display_name="Globex Admin",
        )
        session.commit()

    response = client.get(f"/api/v1/artifacts/{artifact['id']}", headers=auth_headers(other_key))

    assert response.status_code == 404
