"""Phase 7 end-to-end (bounded) flow: upload -> plan -> approve -> queue -> worker.

All runs are offline. The worker reads stored source, SBOM, or image bytes
only. It contacts no cloud account, pulls no image, clones no repository,
and runs no external scanner.
"""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services import artifacts as artifacts_service
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _source_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "src/app.py",
            "token = 'AKIAIOSFODNN7EXAMPLE'\nimport pickle\npickle.loads(data)\n",
        )
        archive.writestr(".github/workflows/ci.yml", "permissions: write-all\n")
        archive.writestr("Dockerfile", "FROM python:latest\nCOPY . .\n")
    return buffer.getvalue()


def _sbom() -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "requests", "version": "2.32.0"},
                {
                    "name": "lodash",
                    "version": "4.17.21",
                    "purl": "pkg:npm/lodash@4.17.21",
                    "licenses": [{"license": {"id": "MIT"}}],
                },
            ],
        }
    ).encode()


def _ready(
    session: Session,
    tenant_id: str,
    *,
    kind: str,
    value: str,
    profile: str,
    artifact_ids: list[str],
    adapter_ids: list[str] | None = None,
) -> tuple[str, str, str, str]:
    target = targets.register_target(session, tenant_id=tenant_id, kind=kind, value=value)
    targets.verify_target(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        observed_token=target.verification_token,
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
        max_duration_seconds=300,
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
        profile=profile,
        environment="lab",
        adapter_ids=adapter_ids,
        artifact_ids=artifact_ids,
    )
    approval = approvals.approve_plan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approver_id="lead",
        expires_at=_future(),
    )
    session.commit()
    return target.id, scope.id, plan.id, approval.id


def test_worker_runs_supply_chain_static_on_source_and_sbom(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    tenant, _ = admin

    with session_factory() as session:
        source = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="source.zip",
            data=_source_zip(),
            declared_kind="source",
        )
        sbom = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="sbom.json", data=_sbom()
        )
        session.commit()
        assert source.artifact.kind == "source"
        assert sbom.artifact.kind == "sbom"

        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="source",
            value="source.zip",
            profile="artifact_static",
            artifact_ids=[source.artifact.id, sbom.artifact.id],
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"supply-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "supply-chain-static"
        assert run.status == "completed"

        categories = {
            finding.category
            for finding in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "source_secret_pattern" in categories
        assert "ci_workflow_permissions" in categories
        assert "dockerfile_unpinned_image" in categories
        assert "sbom_missing_purl" in categories
        assert "supply_chain_inventory" in categories


def test_worker_fails_closed_for_missing_external_tool(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    monkeypatch.setattr("shutil.which", lambda _name: None)
    tenant, _ = admin

    with session_factory() as session:
        source = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="source.zip",
            data=_source_zip(),
            declared_kind="source",
        )
        session.commit()

        _tid, _sid, plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="source",
            value="source.zip",
            profile="artifact_static",
            artifact_ids=[source.artifact.id],
            adapter_ids=["trivy"],
        )
        scan, _created = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"supply-trivy-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()

        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()

        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None
        assert run.plugin_id == "trivy"
        assert run.status == "failed"
        assert "AdapterUnavailable" in (run.error or "")
        assert result.status == "failed"


def test_http_upload_detects_sbom_without_declared_kind(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    response = client.post(
        "/api/v1/artifacts",
        params={"filename": "sbom.json"},
        content=_sbom(),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 201, response.text
    assert response.json()["kind"] == "sbom"
    assert "storage_path" not in response.json()
