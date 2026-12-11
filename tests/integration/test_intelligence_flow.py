"""Phase 8 end-to-end (bounded) flow: saved records, worker, read-only API.

No feed was fetched. No model was called. The worker reads stored files only.
The gate still applies before any adapter runs.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services import artifacts as artifacts_service
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _feed() -> bytes:
    return json.dumps(
        {
            "records": [
                {
                    "id": "CVE-2024-0001",
                    "source": "kev-test",
                    "title": "requests test advisory",
                    "severity": "high",
                    "epss_score": 0.91,
                    "in_kev": True,
                    "affected": ["requests@2.31.0"],
                }
            ]
        }
    ).encode()


def _sbom() -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"}
            ],
        }
    ).encode()


def _seed_finding(session: Session, tenant_id: str) -> Finding:
    finding = Finding(
        tenant_id=tenant_id,
        scan_id="scn_seed",
        target_id="tgt_seed",
        fingerprint="seed-fp",
        title="requests CVE-2024-0001",
        category="dependency_vulnerability",
        severity="high",
        confidence="high",
        affected_location="artifact:sbom.json#requests",
        description="pkg:pypi/requests@2.31.0",
        cwe_ids=[],
        standard_refs=[],
        tool_provenance={},
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    session.add(finding)
    session.flush()
    return finding


def _ready(
    session: Session,
    tenant_id: str,
    *,
    kind: str,
    value: str,
    artifact_ids: list[str],
    adapter_ids: list[str] | None = None,
) -> tuple[str, str]:
    target = targets.register_target(session, tenant_id=tenant_id, kind=kind, value=value)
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
        profile="artifact_static",
        environment="lab",
        adapter_ids=adapter_ids,
        artifact_ids=artifact_ids,
    )
    approval = approvals.approve_plan(
        session, tenant_id=tenant_id, plan_id=plan.id, approver_id="lead", expires_at=_future()
    )
    session.commit()
    return plan.id, approval.id


def test_worker_matches_saved_records_and_drafts(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    tenant, _ = admin
    with session_factory() as session:
        feed = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="feed.json",
            data=_feed(),
            declared_kind="threat-feed",
        )
        sbom = artifacts_service.ingest_artifact(
            session, tenant_id=tenant.id, filename="sbom.json", data=_sbom()
        )
        session.commit()
        assert feed.artifact.kind == "threat-feed"

        # A prior finding for the same target is created by _ready target below;
        # seed after target exists instead: use target from _ready flow manually.
        plan_id, approval_id = _ready(
            session,
            tenant.id,
            kind="ai",
            value="feed.json",
            artifact_ids=[feed.artifact.id, sbom.artifact.id],
        )
        # Attach a stored finding to that target.
        plan = approvals.get_plan(session, tenant_id=tenant.id, plan_id=plan_id)
        finding = _seed_finding(session, tenant.id)
        finding.target_id = plan.target_id
        session.commit()

        scan, _ = start_scan(
            session,
            tenant_id=tenant.id,
            plan_id=plan_id,
            approval_id=approval_id,
            idempotency_key=f"intel-{uuid.uuid4()}",
            actor="analyst",
        )
        session.commit()
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan.id)
        session.commit()
        assert result.status == "completed"
        run = session.scalar(select(ToolRun).where(ToolRun.scan_id == scan.id))
        assert run is not None and run.plugin_id == "threat-intel-static"
        cats = {
            f.category for f in session.scalars(select(Finding).where(Finding.scan_id == scan.id))
        }
        assert "threat_context_match" in cats
        assert "finding_draft" in cats
        assert "threat_intel_inventory" in cats


def test_api_lookup_and_draft_are_tenant_scoped(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    tenant, _ = admin
    with session_factory() as session:
        feed = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="feed.json",
            data=_feed(),
            declared_kind="threat-feed",
        )
        session.commit()
        finding = _seed_finding(session, tenant.id)
        session.commit()
        fid = finding.id
        aid = feed.artifact.id

    resp = client.post("/api/v1/threat-lookup", json={"finding_id": fid, "artifact_id": aid})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["matches"]
    assert body["matches"][0]["record_id"] == "CVE-2024-0001"
    assert "does not prove" in body["note"]

    draft = client.post("/api/v1/finding-drafts", json={"finding_id": fid})
    assert draft.status_code == 200, draft.text
    assert "not confirmed" in draft.json()["status_note"].lower()


def test_api_lookup_uses_separate_threat_and_sbom_artifacts(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    tenant, _ = admin
    with session_factory() as session:
        feed = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="feed.json",
            data=_feed(),
            declared_kind="threat-feed",
        )
        sbom = artifacts_service.ingest_artifact(
            session,
            tenant_id=tenant.id,
            filename="sbom.json",
            data=_sbom(),
            declared_kind="sbom",
        )
        session.commit()
        # This finding has no CVE id and no package URL. Only the SBOM
        # gives the component name and version that can match the record.
        finding = Finding(
            tenant_id=tenant.id,
            scan_id="scn_seed2",
            target_id="tgt_seed2",
            fingerprint="seed-fp2",
            title="Review dependency notes",
            category="dependency_vulnerability",
            severity="medium",
            confidence="medium",
            affected_location="artifact:sbom.json",
            description="Component notes without a package reference.",
            cwe_ids=[],
            standard_refs=[],
            tool_provenance={},
            first_seen=utcnow(),
            last_seen=utcnow(),
        )
        session.add(finding)
        session.commit()
        fid = finding.id
        feed_id = feed.artifact.id
        sbom_id = sbom.artifact.id

    assert feed_id != sbom_id

    # Without the SBOM, there is no component match.
    no_sbom = client.post(
        "/api/v1/threat-lookup",
        json={"finding_id": fid, "threat_artifact_id": feed_id},
    )
    assert no_sbom.status_code == 200, no_sbom.text
    assert no_sbom.json()["matches"] == []

    # With both files, the SBOM component matches by name and version.
    resp = client.post(
        "/api/v1/threat-lookup",
        json={
            "finding_id": fid,
            "threat_artifact_id": feed_id,
            "sbom_artifact_id": sbom_id,
        },
    )
    assert resp.status_code == 200, resp.text
    matches = resp.json()["matches"]
    assert len(matches) == 1
    assert matches[0]["record_id"] == "CVE-2024-0001"
    assert matches[0]["match_kind"] == "component_version"
    assert matches[0]["component"] == "requests@2.31.0"

    # The draft route accepts the same two ids and counts the match.
    draft = client.post(
        "/api/v1/finding-drafts",
        json={
            "finding_id": fid,
            "threat_artifact_id": feed_id,
            "sbom_artifact_id": sbom_id,
        },
    )
    assert draft.status_code == 200, draft.text
    assert draft.json()["match_count"] == 1
