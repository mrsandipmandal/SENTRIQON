"""Finding lifecycle, assignment, remediation and retest records (Phase 9).

Spec section 10.1 defines the lifecycle:
new -> triaged -> validated -> remediation_proposed -> fix_in_progress ->
retest_pending -> resolved, plus side states false_positive, accepted_risk,
duplicate, not_applicable, reopened.

Rules:
- Only the transitions in TRANSITIONS are allowed. Everything else is refused.
- A finding can move to resolved only from retest_pending, and only through
  decide_retest() with a linked retest record. Manual moves cannot use it.
- Creating a remediation or retest record sends no traffic. A retest runs
  later through the normal gate (plan, approval, worker revalidation).
- Every query filters by tenant_id. Cross-tenant ids raise NotFound (404).
- Every change writes an audit event through audit.record (caller commits).
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import Finding, Membership, Remediation, Retest
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.services import audit, notifications

# Spec section 10.1 lifecycle. resolved has no manual outgoing edge: a
# reopened finding must pass through retest_pending first (set by
# request_retest), then decide_retest().
TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"triaged", "false_positive", "duplicate", "not_applicable"}),
    "triaged": frozenset(
        {"validated", "accepted_risk", "false_positive", "duplicate", "not_applicable"}
    ),
    "validated": frozenset({"remediation_proposed", "accepted_risk", "false_positive"}),
    "remediation_proposed": frozenset({"fix_in_progress", "accepted_risk"}),
    "fix_in_progress": frozenset({"retest_pending"}),
    "retest_pending": frozenset({"fix_in_progress"}),
    "resolved": frozenset({"reopened"}),
    "reopened": frozenset({"triaged", "false_positive", "duplicate", "not_applicable"}),
    "false_positive": frozenset({"reopened"}),
    "accepted_risk": frozenset({"reopened"}),
    "duplicate": frozenset({"reopened"}),
    "not_applicable": frozenset({"reopened"}),
}


def get_finding(session: Session, *, tenant_id: str, finding_id: str) -> Finding:
    finding = session.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.tenant_id == tenant_id)
    )
    if finding is None:
        raise NotFound("finding not found")
    return finding


def list_findings(
    session: Session,
    *,
    tenant_id: str,
    scan_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    limit: int = 500,
) -> list[Finding]:
    stmt = select(Finding).where(Finding.tenant_id == tenant_id)
    if scan_id:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status:
        stmt = stmt.where(Finding.status == status)
    stmt = stmt.order_by(Finding.first_seen.desc()).limit(limit)
    return list(session.scalars(stmt))


def diff_scans(
    session: Session, *, tenant_id: str, base_scan_id: str, new_scan_id: str
) -> dict[str, list[Finding]]:
    """Compare two scans by fingerprint: new, fixed and persisting findings."""
    from sentriqon_api.services import scans as scans_service

    scans_service.get_scan(session, tenant_id=tenant_id, scan_id=base_scan_id)
    scans_service.get_scan(session, tenant_id=tenant_id, scan_id=new_scan_id)
    base = {
        finding.fingerprint: finding
        for finding in session.scalars(
            select(Finding).where(Finding.tenant_id == tenant_id, Finding.scan_id == base_scan_id)
        )
    }
    new = {
        finding.fingerprint: finding
        for finding in session.scalars(
            select(Finding).where(Finding.tenant_id == tenant_id, Finding.scan_id == new_scan_id)
        )
    }
    return {
        "new": [finding for fp, finding in new.items() if fp not in base],
        "fixed": [finding for fp, finding in base.items() if fp not in new],
        "persisting": [finding for fp, finding in new.items() if fp in base],
    }


def _move(
    session: Session,
    finding: Finding,
    *,
    actor: str,
    new_status: str,
    action: str,
    detail: dict[str, object] | None = None,
) -> Finding:
    old = finding.status
    finding.status = new_status
    session.flush()
    record_detail: dict[str, object] = {"from": old, "to": new_status}
    if detail:
        record_detail.update(detail)
    audit.record(
        session,
        tenant_id=finding.tenant_id,
        actor=actor,
        action=action,
        object_type="finding",
        object_id=finding.id,
        detail=record_detail,
    )
    return finding


def transition_finding(
    session: Session, *, tenant_id: str, finding_id: str, actor: str, new_status: str
) -> Finding:
    """Move a finding to ``new_status`` if the lifecycle rule allows it.

    Two targets are never allowed here: resolved (needs a retest decision)
    and retest_pending (needs a retest record; see request_retest). Both
    guards run before the generic transition table check.
    """
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    if new_status == "resolved":
        raise PolicyViolation(
            "retest_required",
            "a finding resolves only through a retest decision (decide_retest)",
            status_code=400,
        )
    if new_status == "retest_pending":
        raise PolicyViolation(
            "retest_record_required",
            "retest_pending requires a retest record; use request_retest",
            status_code=400,
        )
    allowed = TRANSITIONS.get(finding.status, frozenset())
    if new_status not in allowed:
        raise PolicyViolation(
            "invalid_transition",
            f"cannot move finding from {finding.status} to {new_status}",
            status_code=400,
        )
    return _move(session, finding, actor=actor, new_status=new_status, action="finding.transition")


def assign_finding(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    actor: str,
    assignee_id: str | None,
    due_at: datetime | None,
) -> Finding:
    """Set or clear the owner and due date. Assignee must belong to the tenant."""
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    if assignee_id is not None:
        member = session.scalar(
            select(Membership).where(
                Membership.tenant_id == tenant_id, Membership.user_id == assignee_id
            )
        )
        if member is None:
            raise PolicyViolation(
                "assignee_not_member",
                "assignee is not a member of this tenant",
                status_code=400,
            )
    finding.assignee_id = assignee_id
    finding.due_at = due_at
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="finding.assign",
        object_type="finding",
        object_id=finding.id,
        detail={"assignee_id": assignee_id, "due_at": due_at.isoformat() if due_at else None},
    )
    if assignee_id is not None:
        outcome = notifications.notify_finding_assigned(
            tenant_id=tenant_id,
            finding_id=finding.id,
            assignee_id=assignee_id,
            due_at=due_at,
            actor=actor,
        )
        if outcome in {"sent", "failed"}:
            audit.record(
                session,
                tenant_id=tenant_id,
                actor=actor,
                action=f"notification.{outcome}",
                object_type="finding",
                object_id=finding.id,
                detail={"event": notifications.EVENT_FINDING_ASSIGNED},
            )
    return finding


def create_remediation(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    actor: str,
    summary: str,
) -> Remediation:
    """Record a proposed fix. Moves the finding to remediation_proposed.

    This creates a record only. It never deploys, commits, or pushes a fix.
    """
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    if (
        finding.status not in TRANSITIONS
        or "remediation_proposed" not in TRANSITIONS[finding.status]
    ):
        raise PolicyViolation(
            "invalid_transition",
            f"cannot propose remediation from status {finding.status}",
            status_code=400,
        )
    remediation = Remediation(
        tenant_id=tenant_id,
        finding_id=finding.id,
        status="proposed",
        summary=summary.strip(),
        created_by=actor,
    )
    session.add(remediation)
    session.flush()
    _move(
        session,
        finding,
        actor=actor,
        new_status="remediation_proposed",
        action="finding.transition",
        detail={"remediation_id": remediation.id},
    )
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="remediation.create",
        object_type="remediation",
        object_id=remediation.id,
        detail={"finding_id": finding.id},
    )
    return remediation


# Two-step remediation approval (owner decision, ADR-0027): security_lead
# first, then tenant_admin. Status "proposed" -> "lead_approved" -> "approved".
REMEDIATION_APPROVAL_STEPS: dict[str, tuple[str, str]] = {
    "proposed": ("security_lead", "lead_approved"),
    "lead_approved": ("tenant_admin", "approved"),
}


def _get_remediation(
    session: Session, *, tenant_id: str, finding: Finding, remediation_id: str
) -> Remediation:
    remediation = session.scalar(
        select(Remediation).where(
            Remediation.id == remediation_id,
            Remediation.tenant_id == tenant_id,
            Remediation.finding_id == finding.id,
        )
    )
    if remediation is None:
        raise NotFound("remediation not found")
    return remediation


def approve_remediation(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    remediation_id: str,
    actor: str,
    role: str,
) -> Remediation:
    """Advance one remediation approval step (ADR-0027).

    Step 1 must be done by security_lead (proposed -> lead_approved).
    Step 2 must be done by tenant_admin (lead_approved -> approved).
    An out-of-order role or an already approved remediation is refused.
    This records an approval only: nothing is deployed, committed or pushed.
    """
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    remediation = _get_remediation(
        session, tenant_id=tenant_id, finding=finding, remediation_id=remediation_id
    )
    step = REMEDIATION_APPROVAL_STEPS.get(remediation.status)
    if step is None:
        raise PolicyViolation(
            "remediation_already_decided",
            f"remediation is already {remediation.status}",
            status_code=400,
        )
    required_role, next_status = step
    if role != required_role:
        raise PolicyViolation(
            "remediation_step_out_of_order",
            f"{remediation.status} approval requires role {required_role}",
            status_code=400,
        )
    old = remediation.status
    remediation.status = next_status
    session.flush()
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="remediation.approve",
        object_type="remediation",
        object_id=remediation.id,
        detail={
            "finding_id": finding.id,
            "from": old,
            "to": next_status,
            "role": role,
        },
    )
    return remediation


def list_remediations(session: Session, *, tenant_id: str, finding_id: str) -> list[Remediation]:
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    return list(
        session.scalars(
            select(Remediation)
            .where(Remediation.tenant_id == tenant_id, Remediation.finding_id == finding.id)
            .order_by(Remediation.created_at)
        )
    )


def request_retest(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    actor: str,
    build_ref: str,
) -> Retest:
    """Record a retest request. Sends no traffic; the check runs later.

    The finding must be in fix_in_progress (or already retest_pending for a
    repeat request). The move to retest_pending happens here.
    """
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    if finding.status not in {"fix_in_progress", "retest_pending"}:
        raise PolicyViolation(
            "invalid_transition",
            f"cannot request retest from status {finding.status}; "
            "the fix must be in progress first",
            status_code=400,
        )
    retest = Retest(
        tenant_id=tenant_id,
        finding_id=finding.id,
        build_ref=build_ref.strip(),
        status="requested",
        requested_by=actor,
    )
    session.add(retest)
    session.flush()
    if finding.status != "retest_pending":
        _move(
            session,
            finding,
            actor=actor,
            new_status="retest_pending",
            action="finding.transition",
            detail={"retest_id": retest.id},
        )
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="retest.request",
        object_type="retest",
        object_id=retest.id,
        detail={"finding_id": finding.id, "build_ref": retest.build_ref},
    )
    return retest


def list_retests(session: Session, *, tenant_id: str, finding_id: str) -> list[Retest]:
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    return list(
        session.scalars(
            select(Retest)
            .where(Retest.tenant_id == tenant_id, Retest.finding_id == finding.id)
            .order_by(Retest.created_at)
        )
    )


def decide_retest(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    actor: str,
    outcome: str,
    scan_id: str | None = None,
) -> Retest:
    """Decide the latest open retest for a finding.

    outcome is one of passed, failed, waived.
    - passed: requires a scan_id (the completed retest scan). Resolves only
      if that scan shows no finding for the same weakness at the same
      location: same fingerprint, or same category + affected_location
      (a scanner may retitle a finding, which changes the fingerprint).
      Otherwise the decision is refused and the retest stays open.
    - failed: requires a scan_id. Finding returns to fix_in_progress.
    - waived: documented human disposition. No scan needed. Resolves.

    Any other outcome is refused. A passed/failed decision without a scan
    is refused: absence of a finding is not proof by itself (section 10.5).
    """
    finding = get_finding(session, tenant_id=tenant_id, finding_id=finding_id)
    if outcome not in {"passed", "failed", "waived"}:
        raise PolicyViolation(
            "invalid_outcome",
            f"outcome must be passed, failed, or waived; got {outcome}",
            status_code=400,
        )
    retest = session.scalar(
        select(Retest)
        .where(
            Retest.tenant_id == tenant_id,
            Retest.finding_id == finding.id,
            Retest.status == "requested",
        )
        .order_by(Retest.created_at.desc())
    )
    if retest is None:
        raise PolicyViolation(
            "no_open_retest",
            "no requested retest exists for this finding",
            status_code=400,
        )
    if outcome in {"passed", "failed"} and not scan_id:
        raise PolicyViolation(
            "scan_required",
            "a passed or failed retest decision needs the retest scan id",
            status_code=400,
        )
    # Evidence check for a pass: the linked completed scan must not contain a
    # finding for the same weakness at the same location. Two signals count:
    # (a) same fingerprint (exact match), or (b) same category and
    # affected_location. Signal (b) matters because the fingerprint is a
    # hash of title+category+location, so a scanner that retitles a finding
    # changes the fingerprint while the weakness stays. If either matches,
    # the passed outcome is refused and the retest stays open.
    if outcome == "passed" and scan_id:
        still_present = session.scalar(
            select(Finding.id).where(
                Finding.tenant_id == tenant_id,
                Finding.scan_id == scan_id,
                or_(
                    Finding.fingerprint == finding.fingerprint,
                    (Finding.category == finding.category)
                    & (Finding.affected_location == finding.affected_location),
                ),
            )
        )
        if still_present is not None:
            raise PolicyViolation(
                "finding_still_present",
                "the linked scan still contains this finding; passed is refused",
                status_code=400,
            )
    if scan_id:
        from sentriqon_api.db.models import Scan

        scan = session.scalar(select(Scan).where(Scan.id == scan_id, Scan.tenant_id == tenant_id))
        if scan is None:
            raise NotFound("retest scan not found")
        # The scan must belong to the same target as the finding.
        from sentriqon_api.services import approvals

        plan = approvals.get_plan(session, tenant_id=tenant_id, plan_id=scan.plan_id)
        if plan.target_id != finding.target_id:
            raise PolicyViolation(
                "scan_target_mismatch",
                "the retest scan does not target the finding target",
                status_code=400,
            )
        if scan.status != "completed":
            raise PolicyViolation(
                "scan_not_completed",
                f"retest scan is {scan.status}, not completed",
                status_code=400,
            )
        retest.scan_id = scan.id

    retest.status = outcome
    retest.decided_at = utcnow()
    if outcome == "passed":
        retest.result_note = "Retest passed."
        new_status = "resolved"
    elif outcome == "failed":
        retest.result_note = (
            "Retest failed: the finding was seen again in the linked scan. "
            "The finding returns to fix_in_progress."
        )
        new_status = "fix_in_progress"
    else:  # waived
        retest.result_note = (
            "Waived by a human disposition recorded in the audit trail. No retest scan was used."
        )
        new_status = "resolved"
    session.flush()
    _move(
        session,
        finding,
        actor=actor,
        new_status=new_status,
        action="finding.transition",
        detail={"retest_id": retest.id, "outcome": outcome, "scan_id": retest.scan_id},
    )
    audit.record(
        session,
        tenant_id=tenant_id,
        actor=actor,
        action="retest.decide",
        object_type="retest",
        object_id=retest.id,
        detail={"finding_id": finding.id, "outcome": outcome},
    )
    return retest
