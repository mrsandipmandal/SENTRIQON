"""Phase 9 end-to-end (bounded) flow: lifecycle via HTTP, SARIF/CSV reports.

No live retest ran here. No scan was started by a remediation or retest call.
Reports use stored facts only.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Finding, Tenant
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _ready(session: Session, tenant_id: str) -> tuple[str, str, str, str, str]:
    """Return (target_id, scan_id, finding_id, plan_id, approval_id)."""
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
    scan, _ = start_scan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key=f"phase9-{uuid.uuid4()}",
        actor="analyst",
    )
    scan.status = "completed"
    finding = Finding(
        tenant_id=tenant_id,
        scan_id=scan.id,
        target_id=target.id,
        fingerprint="phase9-fp",
        title="XSS in lab app",
        category="cross_site_scripting",
        severity="high",
        confidence="high",
        affected_location="https://lab.test/search",
        description="Reflected input in search.",
        cwe_ids=["CWE-79"],
        standard_refs=[],
        tool_provenance={},
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    session.add(finding)
    session.commit()
    return target.id, scan.id, finding.id, plan.id, approval.id


def test_lifecycle_remediation_retest_and_reports(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        target_id, scan_id, fid, _, _ = _ready(session, tenant.id)
        assert target_id

        # Illegal skip and manual resolve are refused.
        bad = client.post(f"/api/v1/findings/{fid}/transition", json={"status": "validated"})
        assert bad.status_code == 400, bad.text
        manual = client.post(f"/api/v1/findings/{fid}/transition", json={"status": "resolved"})
        assert manual.status_code == 400, manual.text
        assert "retest" in manual.text.lower()

        ok = client.post(f"/api/v1/findings/{fid}/transition", json={"status": "triaged"})
        assert ok.status_code == 200, ok.text
        ok = client.post(f"/api/v1/findings/{fid}/transition", json={"status": "validated"})
        assert ok.status_code == 200, ok.text

        rem = client.post(
            f"/api/v1/findings/{fid}/remediations", json={"summary": "Encode output."}
        )
        assert rem.status_code == 201, rem.text

        fix = client.post(f"/api/v1/findings/{fid}/transition", json={"status": "fix_in_progress"})
        assert fix.status_code == 200, fix.text

        ret = client.post(f"/api/v1/findings/{fid}/retests", json={"build_ref": "build-2"})
        assert ret.status_code == 201, ret.text
        assert ret.json()["status"] == "requested"

        waived = client.post(f"/api/v1/findings/{fid}/retests/decide", json={"outcome": "waived"})
        assert waived.status_code == 200, waived.text
        assert waived.json()["status"] == "waived"

        detail = client.get(f"/api/v1/findings/{fid}")
        assert detail.status_code == 200, detail.text
        body = detail.json()
        assert body["status"] == "resolved"
        assert len(body["remediations"]) == 1
        assert body["retests"][0]["status"] == "waived"

        sarif_resp = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "sarif"})
        assert sarif_resp.status_code == 201, sarif_resp.text
        sarif_id = sarif_resp.json()["id"]
        sarif = client.get(f"/api/v1/reports/{sarif_id}")
        assert sarif.status_code == 200, sarif.text
        log = json.loads(sarif.content)
        assert log["version"] == "2.1.0"
        results = log["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["properties"]["sentriqonFindingId"] == fid
        assert results[0]["properties"]["sentriqonStatus"] == "resolved"

        csv_resp = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "csv"})
        assert csv_resp.status_code == 201, csv_resp.text
        csv_id = csv_resp.json()["id"]
        csv_body = client.get(f"/api/v1/reports/{csv_id}")
        assert csv_body.status_code == 200, csv_body.text
        rows = list(csv.DictReader(io.StringIO(csv_body.text)))
        assert len(rows) == 1
        assert rows[0]["finding_id"] == fid
        assert rows[0]["status"] == "resolved"
        assert rows[0]["retest_status"] == "waived"


def test_remediation_two_step_approval_lead_then_admin(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    make_key,
) -> None:
    """ADR-0027: security_lead first, then tenant_admin; order is enforced."""
    tenant, _ = admin
    _, analyst_key = make_key(tenant.id, "security_analyst")
    _, lead_key = make_key(tenant.id, "security_lead")
    _, admin_key = make_key(tenant.id, "tenant_admin")
    with session_factory() as session:
        _, _, fid, _, _ = _ready(session, tenant.id)

    analyst = {"X-API-Key": analyst_key}
    lead = {"X-API-Key": lead_key}
    tenant_admin = {"X-API-Key": admin_key}

    for status in ("triaged", "validated"):
        ok = client.post(
            f"/api/v1/findings/{fid}/transition", json={"status": status}, headers=analyst
        )
        assert ok.status_code == 200, ok.text
    rem = client.post(
        f"/api/v1/findings/{fid}/remediations",
        json={"summary": "Encode output."},
        headers=analyst,
    )
    assert rem.status_code == 201, rem.text
    rem_id = rem.json()["id"]
    assert rem.json()["status"] == "proposed"
    approve_url = f"/api/v1/findings/{fid}/remediations/{rem_id}/approve"

    # A non-approver role cannot call the route.
    refused_role = client.post(approve_url, headers=analyst)
    assert refused_role.status_code == 403, refused_role.text

    # tenant_admin cannot take step 1; security_lead must go first.
    out_of_order = client.post(approve_url, headers=tenant_admin)
    assert out_of_order.status_code == 400, out_of_order.text
    assert out_of_order.json()["code"] == "remediation_step_out_of_order"

    step1 = client.post(approve_url, headers=lead)
    assert step1.status_code == 200, step1.text
    assert step1.json()["status"] == "lead_approved"

    # security_lead cannot take step 2.
    wrong_step2 = client.post(approve_url, headers=lead)
    assert wrong_step2.status_code == 400, wrong_step2.text
    assert wrong_step2.json()["code"] == "remediation_step_out_of_order"

    step2 = client.post(approve_url, headers=tenant_admin)
    assert step2.status_code == 200, step2.text
    assert step2.json()["status"] == "approved"

    # Already approved: further approve is refused.
    again = client.post(approve_url, headers=tenant_admin)
    assert again.status_code == 400, again.text
    assert again.json()["code"] == "remediation_already_decided"


def test_pdf_report_accepted_and_unknown_format_rejected(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
) -> None:
    tenant, _ = admin
    with session_factory() as session:
        _, scan_id, _, _, _ = _ready(session, tenant.id)

    # PDF is now an accepted format (ADR-0019).
    resp = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "pdf"})
    assert resp.status_code == 201, resp.text
    assert resp.json()["format"] == "pdf"
    pdf_id = resp.json()["id"]
    fetched = client.get(f"/api/v1/reports/{pdf_id}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.headers["content-type"].startswith("application/pdf")
    assert fetched.content.startswith(b"%PDF-")

    bad = client.post("/api/v1/reports", json={"scan_id": scan_id, "format": "xml"})
    assert bad.status_code == 422, bad.text
