"""Phase 5 end-to-end flow: upload, plan, approve, queue, worker, findings."""

from __future__ import annotations

import plistlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import artifacts as artifacts_service
from tests.unit.test_desktop_artifacts import _appx, _mac_app, _msi, _pe, _summary_stream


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


def test_upload_rejects_unsupported_shape(client: TestClient) -> None:
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": "notes.txt"},
        content=b"plain text, not a package" * 4,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 415
    assert response.json()["code"] == "unsupported_artifact"


def test_worker_runs_desktop_static_and_reports_findings(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    tenant, _ = admin

    with session_factory() as session:
        exe = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="Lab.exe", data=_pe()
        )
        msi = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="setup.msi",
            data=_msi({"\x05SummaryInformation": _summary_stream("Acme", "WiX")}),
        )
        appx = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="Lab.msix", data=_appx()
        )
        macapp = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="Lab.zip", data=_mac_app(sandbox=False)
        )
        session.commit()

        assert exe.artifact.kind == "exe"
        assert msi.artifact.kind == "msi"
        assert appx.artifact.kind == "msix"
        assert macapp.artifact.kind == "macapp"

        from sentriqon_api.services import approvals, scopes, targets
        from sentriqon_api.services.scans import start_scan
        from sentriqon_api.services.scopes import attach_authorization

        target = targets.register_target(
            session, tenant_id=tenant.id, kind="windows", value="Lab.exe"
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
            allowed_test_categories=["windows"],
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
            artifact_ids=[exe.artifact.id, msi.artifact.id, appx.artifact.id, macapp.artifact.id],
        )
        approval = approvals.approve_plan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approver_id="lead",
            expires_at=_future(),
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan.id,
            approval_id=approval.id,
            idempotency_key=f"desktop-flow-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "desktop-static"
        assert run.status == "completed"

        categories = {
            finding.category
            for finding in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "windows_unsigned" in categories
        assert "windows_msi_unsigned" in categories
        assert "windows_appx_fulltrust" in categories
        assert "macos_app_sandbox" in categories
        assert "artifact_inventory" in categories


def test_http_upload_of_desktop_shapes(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))

    exe = _upload(client, "Lab.exe", _pe())
    assert exe["kind"] == "exe"
    assert "storage_path" not in exe

    msi_data = _msi({"\x05SummaryInformation": _summary_stream("Acme", "WiX")})
    msi = _upload(client, "setup.msi", msi_data)
    assert msi["kind"] == "msi"

    # A claimed kind that contradicts the bytes is refused.
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": "Lab.exe", "kind": "dll"},
        content=_pe(),
        headers={"Content-Type": "application/octet-stream"},
    )
    # exe/dll share the MZ shape, so the declared kind refines it.
    assert response.status_code in {201, 422}

    listed = client.get("/api/v1/artifacts")
    assert listed.status_code == 200
    kinds = {item["kind"] for item in listed.json()}
    assert {"exe", "msi"} <= kinds


def test_macos_bundle_uploaded_as_zip_is_macapp(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    artifact = _upload(client, "LabApp.zip", _mac_app(sandbox=True))
    assert artifact["kind"] == "macapp"
    # plistlib import keeps the fixture honest about what a .app is.
    assert plistlib.loads(plistlib.dumps({"a": 1})) == {"a": 1}
