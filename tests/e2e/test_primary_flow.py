"""API-level end-to-end test of the primary flow.

The API runs against a fresh migrated SQLite database through TestClient,
the worker runs as a separate process, and every step is driven through the
public HTTP API: target verification, scope, authorization, plan approval,
scan start, findings/evidence, reports and audit trail.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from sentriqon_api.db.migrate import upgrade_head
from sentriqon_api.db.session import make_engine, make_session_factory
from sentriqon_api.main import create_app
from sentriqon_api.services.identity import (
    add_membership,
    bootstrap_admin,
    create_user,
    issue_credential,
)
from tests.conftest import auth_headers

REPO_ROOT = Path(__file__).resolve().parents[2]


def _future_iso(days: int = 7) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def test_primary_flow_through_api_and_worker_process(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'e2e.db'}"
    artifacts_dir = tmp_path / "artifacts"
    upgrade_head(db_url)
    engine = make_engine(db_url)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            _tenant, admin_key = bootstrap_admin(
                session,
                tenant_name="E2E Acme",
                slug="e2e-acme",
                email="admin@e2e.test",
                display_name="E2E Admin",
                role="tenant_admin",
            )
            lead = create_user(session, email="lead@e2e.test", display_name="E2E Lead")
            add_membership(session, tenant_id=_tenant.id, user_id=lead.id, role="security_lead")
            _, lead_key = issue_credential(
                session, tenant_id=_tenant.id, user_id=lead.id, role="security_lead"
            )
            session.commit()
    finally:
        engine.dispose()

    app = create_app(database_url=db_url, run_migrations=False)
    with TestClient(app) as client:
        client.headers["X-API-Key"] = admin_key

        target = client.post(
            "/api/v1/targets", json={"kind": "web", "value": "https://93.184.216.34"}
        )
        assert target.status_code == 201, target.text
        target_id = target.json()["id"]
        verify = client.post(
            f"/api/v1/targets/{target_id}/verify",
            json={"observed_token": target.json()["verification_token"]},
        )
        assert verify.status_code == 200, verify.text

        scope = client.post(
            "/api/v1/scopes",
            json={
                "target_id": target_id,
                "hosts": ["93.184.216.34"],
                "url_prefixes": ["https://93.184.216.34/"],
                "ports": [443],
                "environment": "lab",
                "exclusions": ["excluded.lab.test"],
                "allowed_test_categories": ["passive", "web"],
                "max_requests_per_second": 2,
                "max_concurrency": 1,
                "max_duration_seconds": 300,
                "expires_at": _future_iso(),
            },
        )
        assert scope.status_code == 201, scope.text
        scope_id = scope.json()["id"]

        auth = client.post(
            "/api/v1/authorizations",
            json={
                "target_id": target_id,
                "evidence_ref": "sow://e2e/lab",
                "expires_at": _future_iso(30),
            },
        )
        assert auth.status_code == 201, auth.text

        plan = client.post(
            "/api/v1/scan-plans",
            json={
                "target_id": target_id,
                "scope_id": scope_id,
                "profile": "safe_active",
                "environment": "lab",
                "adapter_ids": ["mock-lab"],
            },
        )
        assert plan.status_code == 201, plan.text
        plan_id = plan.json()["id"]

        # The gate refuses a scan before approval.
        early = client.post(
            "/api/v1/scans",
            json={"plan_id": plan_id, "approval_id": "apr_missing", "idempotency_key": "e2e-1"},
        )
        assert early.status_code == 409, early.text
        assert early.json()["code"] == "plan_not_approved"

        approval = client.post(
            f"/api/v1/scan-plans/{plan_id}/approve",
            json={"expires_at": _future_iso()},
            headers=auth_headers(lead_key),
        )
        assert approval.status_code == 201, approval.text
        approval_id = approval.json()["id"]

        started = client.post(
            "/api/v1/scans",
            json={"plan_id": plan_id, "approval_id": approval_id, "idempotency_key": "e2e-1"},
        )
        assert started.status_code == 201, started.text
        scan_id = started.json()["id"]
        assert started.json()["status"] == "queued"

        # Run the worker as a separate process, as production does.
        env = os.environ.copy()
        env["SENTRIQON_DATABASE_URL"] = db_url
        env["SENTRIQON_ARTIFACT_DIR"] = str(artifacts_dir)
        worker = subprocess.run(  # noqa: S603 - fixed repo script and test interpreter
            [sys.executable, str(REPO_ROOT / "scripts" / "run_worker.py"), "--once"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert worker.returncode == 0, worker.stderr
        assert scan_id in worker.stdout, worker.stdout + worker.stderr

        scan = client.get(f"/api/v1/scans/{scan_id}")
        assert scan.status_code == 200, scan.text
        assert scan.json()["status"] == "completed", (worker.stdout, worker.stderr)

        findings = client.get("/api/v1/findings", params={"scan_id": scan_id})
        assert findings.status_code == 200, findings.text
        rows = findings.json()
        assert len(rows) == 2
        assert {row["severity"] for row in rows} == {"medium", "low"}

        detail = client.get(f"/api/v1/findings/{rows[0]['id']}")
        assert detail.status_code == 200, detail.text
        assert detail.json()["evidence"]

        report = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "json"})
        assert report.status_code == 201, report.text
        document = json.loads(client.get(f"/api/v1/reports/{report.json()['id']}").text)
        assert document["summary"]["total"] == 2
        assert document["scan"]["status"] == "completed"
        assert document["scope"]["exclusions"] == ["excluded.lab.test"]
        assert document["tools"][0]["plugin_id"] == "mock-lab"
        assert document["methodology"]["approach"]

        html_report = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "html"})
        assert html_report.status_code == 201, html_report.text
        html = client.get(f"/api/v1/reports/{html_report.json()['id']}").text
        assert "Tools and versions" in html
        assert "mock-lab" in html

        audit = client.get("/api/v1/audit-events")
        assert audit.status_code == 200, audit.text
        actions = {event["action"] for event in audit.json()}
        assert {"target.register", "plan.approve", "scan.start", "scan.complete"} <= actions
