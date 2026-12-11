"""Phase 9 units: lifecycle rules, assignment, remediation, retest decisions.

No live scan runs here. A passed/failed decision needs a stored completed
scan for the same target. No traffic is sent by any call in this file.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Finding
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services import findings as findings_service
from sentriqon_api.services.identity import create_user
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _seed_finding(session: Session, tenant_id: str, target_id: str = "tgt_seed") -> Finding:
    finding = Finding(
        tenant_id=tenant_id,
        scan_id="scn_seed",
        target_id=target_id,
        fingerprint="seed-fp9",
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
    session.flush()
    return finding


def _ready_target(session: Session, tenant_id: str) -> tuple[str, str, str]:
    """Return (target_id, plan_id, approval_id) for a gated lab scan."""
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
    return target.id, plan.id, approval.id


def _to_fix_in_progress(session: Session, tenant_id: str, finding: Finding) -> None:
    findings_service.transition_finding(
        session, tenant_id=tenant_id, finding_id=finding.id, actor="a", new_status="triaged"
    )
    findings_service.transition_finding(
        session, tenant_id=tenant_id, finding_id=finding.id, actor="a", new_status="validated"
    )
    findings_service.create_remediation(
        session, tenant_id=tenant_id, finding_id=finding.id, actor="a", summary="Encode output."
    )
    findings_service.transition_finding(
        session,
        tenant_id=tenant_id,
        finding_id=finding.id,
        actor="a",
        new_status="fix_in_progress",
    )
    session.commit()


def test_lifecycle_moves_in_order_and_rejects_skips(session, admin) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    session.commit()

    with pytest.raises(PolicyViolation):
        findings_service.transition_finding(
            session, tenant_id=tenant.id, finding_id=finding.id, actor="a", new_status="validated"
        )
    with pytest.raises(PolicyViolation):
        findings_service.transition_finding(
            session, tenant_id=tenant.id, finding_id=finding.id, actor="a", new_status="resolved"
        )

    findings_service.transition_finding(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", new_status="triaged"
    )
    session.commit()
    assert finding.status == "triaged"


def test_assign_requires_tenant_member(session, admin) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    user = create_user(session, email="dev@acme.test", display_name="Dev")
    session.commit()

    with pytest.raises(PolicyViolation):
        findings_service.assign_finding(
            session,
            tenant_id=tenant.id,
            finding_id=finding.id,
            actor="a",
            assignee_id=user.id,
            due_at=None,
        )


def test_remediation_requires_validated_and_moves_status(session, admin) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    session.commit()

    with pytest.raises(PolicyViolation):
        findings_service.create_remediation(
            session, tenant_id=tenant.id, finding_id=finding.id, actor="a", summary="Fix it."
        )

    findings_service.transition_finding(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", new_status="triaged"
    )
    findings_service.transition_finding(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", new_status="validated"
    )
    remediation = findings_service.create_remediation(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", summary="Encode output."
    )
    session.commit()
    assert remediation.status == "proposed"
    assert finding.status == "remediation_proposed"


def test_retest_passed_resolves_with_completed_scan(session, admin) -> None:
    tenant, _ = admin
    target_id, plan_id, approval_id = _ready_target(session, tenant.id)
    finding = _seed_finding(session, tenant.id, target_id=target_id)
    session.commit()
    _to_fix_in_progress(session, tenant.id, finding)

    retest = findings_service.request_retest(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", build_ref="build-2"
    )
    session.commit()
    assert finding.status == "retest_pending"

    with pytest.raises(PolicyViolation):
        findings_service.decide_retest(
            session, tenant_id=tenant.id, finding_id=finding.id, actor="a", outcome="passed"
        )

    scan, _ = start_scan(
        session,
        tenant_id=tenant.id,
        plan_id=plan_id,
        approval_id=approval_id,
        idempotency_key="retest-pass-1",
        actor="analyst",
    )
    scan.status = "completed"
    session.commit()
    decided = findings_service.decide_retest(
        session,
        tenant_id=tenant.id,
        finding_id=finding.id,
        actor="a",
        outcome="passed",
        scan_id=scan.id,
    )
    session.commit()
    assert decided.id == retest.id
    assert decided.status == "passed"
    assert finding.status == "resolved"


def test_retest_waived_resolves_without_scan(session, admin) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    session.commit()
    _to_fix_in_progress(session, tenant.id, finding)
    findings_service.request_retest(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", build_ref="build-2"
    )
    session.commit()

    decided = findings_service.decide_retest(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", outcome="waived"
    )
    session.commit()
    assert decided.status == "waived"
    assert finding.status == "resolved"


def test_cross_tenant_finding_is_not_found(session, admin, session_factory) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    session.commit()
    fid = finding.id

    from sentriqon_api.services.identity import bootstrap_admin

    with session_factory() as other:
        other_tenant, _ = bootstrap_admin(
            other,
            tenant_name="Other",
            slug="other9",
            email="o@other.test",
            display_name="Other",
            role="security_lead",
        )
        other.commit()
        with pytest.raises(NotFound):
            findings_service.get_finding(other, tenant_id=other_tenant.id, finding_id=fid)


def test_manual_retest_pending_transition_is_refused(session, admin) -> None:
    tenant, _ = admin
    finding = _seed_finding(session, tenant.id)
    session.commit()
    _to_fix_in_progress(session, tenant.id, finding)

    with pytest.raises(PolicyViolation):
        findings_service.transition_finding(
            session,
            tenant_id=tenant.id,
            finding_id=finding.id,
            actor="a",
            new_status="retest_pending",
        )
    session.rollback()
    assert finding.status == "fix_in_progress"


def test_retest_passed_is_refused_when_scan_still_has_finding(session, admin) -> None:
    tenant, _ = admin
    target_id, plan_id, approval_id = _ready_target(session, tenant.id)
    finding = _seed_finding(session, tenant.id, target_id=target_id)
    session.commit()
    _to_fix_in_progress(session, tenant.id, finding)

    retest = findings_service.request_retest(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", build_ref="build-2"
    )
    session.commit()

    scan, _ = start_scan(
        session,
        tenant_id=tenant.id,
        plan_id=plan_id,
        approval_id=approval_id,
        idempotency_key="retest-still-1",
        actor="analyst",
    )
    scan.status = "completed"
    # Same fingerprint in the retest scan: the weakness still appears.
    session.add(
        Finding(
            tenant_id=tenant.id,
            scan_id=scan.id,
            target_id=target_id,
            fingerprint=finding.fingerprint,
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
    )
    session.commit()

    with pytest.raises(PolicyViolation, match="still contains"):
        findings_service.decide_retest(
            session,
            tenant_id=tenant.id,
            finding_id=finding.id,
            actor="a",
            outcome="passed",
            scan_id=scan.id,
        )
    session.rollback()
    session.refresh(finding)
    session.refresh(retest)
    assert finding.status == "retest_pending"
    assert retest.status == "requested"


def test_retest_passed_is_refused_when_fingerprint_changed(session, admin) -> None:
    tenant, _ = admin
    target_id, plan_id, approval_id = _ready_target(session, tenant.id)
    finding = _seed_finding(session, tenant.id, target_id=target_id)
    session.commit()
    _to_fix_in_progress(session, tenant.id, finding)

    retest = findings_service.request_retest(
        session, tenant_id=tenant.id, finding_id=finding.id, actor="a", build_ref="build-2"
    )
    session.commit()

    scan, _ = start_scan(
        session,
        tenant_id=tenant.id,
        plan_id=plan_id,
        approval_id=approval_id,
        idempotency_key="retest-changedfp-1",
        actor="analyst",
    )
    scan.status = "completed"
    # Retitled finding: new fingerprint, same category and location.
    session.add(
        Finding(
            tenant_id=tenant.id,
            scan_id=scan.id,
            target_id=target_id,
            fingerprint="different-fp-after-retitle",
            title="Cross-site scripting (retitled)",
            category=finding.category,
            severity="high",
            confidence="high",
            affected_location=finding.affected_location,
            description="Reflected input in search.",
            cwe_ids=["CWE-79"],
            standard_refs=[],
            tool_provenance={},
            first_seen=utcnow(),
            last_seen=utcnow(),
        )
    )
    session.commit()

    with pytest.raises(PolicyViolation, match="still contains"):
        findings_service.decide_retest(
            session,
            tenant_id=tenant.id,
            finding_id=finding.id,
            actor="a",
            outcome="passed",
            scan_id=scan.id,
        )
    session.rollback()
    session.refresh(finding)
    session.refresh(retest)
    assert finding.status == "retest_pending"
    assert retest.status == "requested"
