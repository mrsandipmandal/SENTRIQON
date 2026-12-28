"""REST surface (spec §13)."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.api.v1 import schemas
from sentriqon_api.auth import (
    AUDITOR,
    CLIENT_VIEWER,
    PLATFORM_OWNER,
    SECURITY_ANALYST,
    SECURITY_LEAD,
    TENANT_ADMIN,
    Principal,
    authenticated_session,
    require_roles,
)
from sentriqon_api.db.base import as_utc
from sentriqon_api.db.models import AuditEvent, Finding, FindingEvidence, Report
from sentriqon_api.errors import NotFound
from sentriqon_api.scanning import pdf as pdf_service
from sentriqon_api.scanning import reports as reports_service
from sentriqon_api.services import approvals, audit, billing, identity, inventory, scopes, targets
from sentriqon_api.services import artifacts as artifacts_service
from sentriqon_api.services import findings as findings_service
from sentriqon_api.services import quotas as quotas_service
from sentriqon_api.services import rate_limit as rate_limit_service
from sentriqon_api.services import retention as retention_service

router = APIRouter(prefix="/api/v1", tags=["v1"])

_WRITE_ROLES = (SECURITY_ANALYST, SECURITY_LEAD, TENANT_ADMIN)
_ADMIN_ROLES = (TENANT_ADMIN, SECURITY_LEAD)

# Module-level dependencies: FastAPI reuses these callables and ruff's B008
# (function call in a default) does not apply.
_write_access = require_roles(*_WRITE_ROLES)
_admin_access = require_roles(*_ADMIN_ROLES)
_approve_access = require_roles(SECURITY_LEAD)
_remediation_approve_access = require_roles(SECURITY_LEAD, TENANT_ADMIN)
_audit_access = require_roles(AUDITOR, TENANT_ADMIN, PLATFORM_OWNER)
_billing_read_access = require_roles(AUDITOR, TENANT_ADMIN, PLATFORM_OWNER, SECURITY_LEAD)
_read_access = require_roles(SECURITY_ANALYST, SECURITY_LEAD, TENANT_ADMIN, AUDITOR, CLIENT_VIEWER)


@router.post("/targets", response_model=schemas.TargetOut, status_code=201)
def register_target(
    body: schemas.TargetCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.TargetOut:
    target = targets.register_target(
        session, tenant_id=principal.tenant_id, kind=body.kind, value=body.value
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="target.register",
        object_type="target",
        object_id=target.id,
    )
    session.commit()
    return schemas.TargetOut.model_validate(target)


@router.get("/targets", response_model=list[schemas.TargetOut])
def list_targets(
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.TargetOut]:
    return [
        schemas.TargetOut.model_validate(t)
        for t in targets.list_targets(session, tenant_id=principal.tenant_id)
    ]


@router.post("/targets/{target_id}/verify", response_model=schemas.TargetOut)
def verify_target(
    target_id: str,
    body: schemas.VerifyRequest,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.TargetOut:
    target = targets.verify_target(
        session,
        tenant_id=principal.tenant_id,
        target_id=target_id,
        observed_token=body.observed_token,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="target.verify",
        object_type="target",
        object_id=target.id,
    )
    session.commit()
    return schemas.TargetOut.model_validate(target)


@router.get(
    "/targets/{target_id}/verification-instructions",
    response_model=schemas.TargetVerificationOut,
)
def target_verification_instructions(
    target_id: str,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.TargetVerificationOut:
    target = targets.get_target(session, tenant_id=principal.tenant_id, target_id=target_id)
    return schemas.TargetVerificationOut.model_validate(targets.verification_instructions(target))


@router.post("/targets/{target_id}/reverify", response_model=schemas.TargetOut)
def reverify_target(
    target_id: str,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.TargetOut:
    target = targets.restart_verification(
        session, tenant_id=principal.tenant_id, target_id=target_id
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="target.reverify",
        object_type="target",
        object_id=target.id,
    )
    session.commit()
    return schemas.TargetOut.model_validate(target)


@router.post("/scopes/check", response_model=schemas.ScopeCheckOut)
def check_scope(
    body: schemas.ScopeCheckIn,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ScopeCheckOut:
    result = scopes.check_scope_url(
        session,
        tenant_id=principal.tenant_id,
        url=body.url,
        scope_id=body.scope_id,
    )
    try:
        host = (urlsplit(body.url).hostname or "").lower()[:255]
    except ValueError:
        host = ""
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="scope.check",
        object_type="scope",
        object_id=str(result["scope_id"] or "none"),
        detail={
            "host": host,
            "allowed": bool(result["allowed"]),
            "code": str(result["code"]),
        },
    )
    session.commit()
    return schemas.ScopeCheckOut.model_validate(result)


@router.post("/scopes", response_model=schemas.ScopeOut, status_code=201)
def create_scope(
    body: schemas.ScopeCreate,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ScopeOut:
    scope = scopes.create_scope(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        hosts=body.hosts,
        url_prefixes=body.url_prefixes,
        ports=body.ports,
        environment=body.environment,
        exclusions=body.exclusions,
        allowed_test_categories=body.allowed_test_categories,
        max_requests_per_second=body.max_requests_per_second,
        max_concurrency=body.max_concurrency,
        max_duration_seconds=body.max_duration_seconds,
        approver_id=principal.actor,
        expires_at=body.expires_at,
        allow_private=body.allow_private,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="scope.create",
        object_type="scope",
        object_id=scope.id,
        detail={
            "hosts": scope.hosts,
            "environment": scope.environment,
            "allow_private": scope.allow_private,
        },
    )
    session.commit()
    return schemas.ScopeOut.model_validate(scope)


@router.post("/authorizations", response_model=schemas.AuthorizationOut, status_code=201)
def attach_authorization(
    body: schemas.AuthorizationCreate,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.AuthorizationOut:
    record = scopes.attach_authorization(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        evidence_ref=body.evidence_ref,
        expires_at=body.expires_at,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="authorization.attach",
        object_type="authorization",
        object_id=record.id,
    )
    session.commit()
    return schemas.AuthorizationOut.model_validate(record)


@router.post("/scan-plans", response_model=schemas.PlanOut, status_code=201)
def create_plan(
    body: schemas.PlanCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.PlanOut:
    plan = approvals.create_plan(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        scope_id=body.scope_id,
        profile=body.profile,
        environment=body.environment,
        adapter_ids=body.adapter_ids,
        auth_profile_id=body.auth_profile_id,
        artifact_ids=body.artifact_ids,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="plan.create",
        object_type="scan_plan",
        object_id=plan.id,
    )
    session.commit()
    return schemas.PlanOut.model_validate(plan)


@router.post("/scan-plans/{plan_id}/approve", response_model=schemas.ApprovalOut, status_code=201)
def approve_plan(
    plan_id: str,
    body: schemas.ApproveRequest,
    principal: Principal = Depends(_approve_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ApprovalOut:
    approval = approvals.approve_plan(
        session,
        tenant_id=principal.tenant_id,
        plan_id=plan_id,
        approver_id=principal.actor,
        expires_at=body.expires_at,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="plan.approve",
        object_type="approval",
        object_id=approval.id,
    )
    session.commit()
    return schemas.ApprovalOut.model_validate(approval)


@router.post("/scans", response_model=schemas.ScanOut)
def start_scan(
    body: schemas.ScanStartIn,
    response: Response,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ScanOut:
    from sentriqon_api.services import scans as scans_service

    scan, created = scans_service.start_scan(
        session,
        tenant_id=principal.tenant_id,
        plan_id=body.plan_id,
        approval_id=body.approval_id,
        idempotency_key=body.idempotency_key,
        actor=principal.actor,
    )
    session.commit()
    response.status_code = 201 if created else 200
    return schemas.ScanOut.model_validate(scan)


@router.get("/scans/{scan_id}", response_model=schemas.ScanOut)
def get_scan(
    scan_id: str,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ScanOut:
    from sentriqon_api.services import scans as scans_service

    scan = scans_service.get_scan(session, tenant_id=principal.tenant_id, scan_id=scan_id)
    return schemas.ScanOut.model_validate(scan)


@router.get("/scans/{scan_id}/diff", response_model=schemas.FindingDiffOut)
def scan_diff(
    scan_id: str,
    base_scan_id: str = Query(min_length=1, max_length=64),
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.FindingDiffOut:
    diff = findings_service.diff_scans(
        session,
        tenant_id=principal.tenant_id,
        base_scan_id=base_scan_id,
        new_scan_id=scan_id,
    )
    return schemas.FindingDiffOut(
        base_scan_id=base_scan_id,
        new_scan_id=scan_id,
        new=[schemas.FindingOut.model_validate(f) for f in diff["new"]],
        fixed=[schemas.FindingOut.model_validate(f) for f in diff["fixed"]],
        persisting=[schemas.FindingOut.model_validate(f) for f in diff["persisting"]],
        counts={key: len(value) for key, value in diff.items()},
    )


@router.post("/scans/{scan_id}/cancel", response_model=schemas.ScanOut)
def cancel_scan(
    scan_id: str,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ScanOut:
    from sentriqon_api.services import scans as scans_service

    scan = scans_service.cancel_scan(
        session, tenant_id=principal.tenant_id, scan_id=scan_id, actor=principal.actor
    )
    session.commit()
    return schemas.ScanOut.model_validate(scan)


@router.get("/audit-events", response_model=list[schemas.AuditOut])
def list_audit_events(
    principal: Principal = Depends(_audit_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.AuditOut]:
    events = session.scalars(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == principal.tenant_id)
        .order_by(AuditEvent.created_at.desc())
        .limit(200)
    )
    return [schemas.AuditOut.model_validate(event) for event in events]


@router.get("/findings", response_model=list[schemas.FindingOut])
def list_findings(
    scan_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.FindingOut]:
    findings = findings_service.list_findings(
        session,
        tenant_id=principal.tenant_id,
        scan_id=scan_id,
        severity=severity,
    )
    return [schemas.FindingOut.model_validate(f) for f in findings]


@router.get("/findings/{finding_id}", response_model=schemas.FindingDetailOut)
def get_finding(
    finding_id: str,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.FindingDetailOut:
    finding = session.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.tenant_id == principal.tenant_id)
    )
    if finding is None:
        raise NotFound("finding not found")
    evidence = session.scalars(
        select(FindingEvidence).where(
            FindingEvidence.finding_id == finding.id,
            FindingEvidence.tenant_id == principal.tenant_id,
        )
    )
    detail = schemas.FindingDetailOut.model_validate(finding)
    detail.evidence = [schemas.EvidenceOut.model_validate(item) for item in evidence]
    detail.remediations = [
        schemas.RemediationOut.model_validate(item)
        for item in findings_service.list_remediations(
            session, tenant_id=principal.tenant_id, finding_id=finding.id
        )
    ]
    detail.retests = [
        schemas.RetestOut.model_validate(item)
        for item in findings_service.list_retests(
            session, tenant_id=principal.tenant_id, finding_id=finding.id
        )
    ]
    return detail


# --- Phase 9: finding lifecycle, remediation, retest ---------------------- #


@router.post("/findings/{finding_id}/transition", response_model=schemas.FindingOut)
def transition_finding(
    finding_id: str,
    body: schemas.FindingTransitionIn,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.FindingOut:
    finding = findings_service.transition_finding(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        actor=principal.actor,
        new_status=body.status,
    )
    session.commit()
    return schemas.FindingOut.model_validate(finding)


@router.post("/findings/{finding_id}/assign", response_model=schemas.FindingOut)
def assign_finding(
    finding_id: str,
    body: schemas.FindingAssignIn,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.FindingOut:
    finding = findings_service.assign_finding(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        actor=principal.actor,
        assignee_id=body.assignee_id,
        due_at=body.due_at,
    )
    session.commit()
    return schemas.FindingOut.model_validate(finding)


@router.post(
    "/findings/{finding_id}/remediations",
    response_model=schemas.RemediationOut,
    status_code=201,
)
def create_remediation(
    finding_id: str,
    body: schemas.RemediationCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RemediationOut:
    remediation = findings_service.create_remediation(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        actor=principal.actor,
        summary=body.summary,
    )
    session.commit()
    return schemas.RemediationOut.model_validate(remediation)


@router.post(
    "/findings/{finding_id}/remediations/{remediation_id}/approve",
    response_model=schemas.RemediationOut,
)
def approve_remediation(
    finding_id: str,
    remediation_id: str,
    principal: Principal = Depends(_remediation_approve_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RemediationOut:
    remediation = findings_service.approve_remediation(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        remediation_id=remediation_id,
        actor=principal.actor,
        role=principal.role,
    )
    session.commit()
    return schemas.RemediationOut.model_validate(remediation)


@router.post("/findings/{finding_id}/retests", response_model=schemas.RetestOut, status_code=201)
def request_retest(
    finding_id: str,
    body: schemas.RetestCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RetestOut:
    retest = findings_service.request_retest(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        actor=principal.actor,
        build_ref=body.build_ref,
    )
    session.commit()
    return schemas.RetestOut.model_validate(retest)


@router.post("/findings/{finding_id}/retests/decide", response_model=schemas.RetestOut)
def decide_retest(
    finding_id: str,
    body: schemas.RetestDecideIn,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RetestOut:
    retest = findings_service.decide_retest(
        session,
        tenant_id=principal.tenant_id,
        finding_id=finding_id,
        actor=principal.actor,
        outcome=body.outcome,
        scan_id=body.scan_id,
    )
    session.commit()
    return schemas.RetestOut.model_validate(retest)


@router.post("/reports", response_model=schemas.ReportOut, status_code=201)
def create_report(
    body: schemas.ReportCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ReportOut:
    report = reports_service.generate_report(
        session,
        tenant_id=principal.tenant_id,
        scan_id=body.scan_id,
        report_format=body.format,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="report.generate",
        object_type="report",
        object_id=report.id,
        detail={"scan_id": body.scan_id, "format": body.format},
    )
    session.commit()
    return schemas.ReportOut.model_validate(report)


@router.get("/reports/{report_id}")
def get_report(
    report_id: str,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> Response:
    report = session.scalar(
        select(Report).where(Report.id == report_id, Report.tenant_id == principal.tenant_id)
    )
    if report is None:
        raise NotFound("report not found")
    media_types = {
        "json": "application/json",
        "html": "text/html",
        "sarif": "application/sarif+json",
        "csv": "text/csv; charset=utf-8",
        "pdf": "application/pdf",
    }
    body = report.content.encode("latin-1") if report.format == "pdf" else report.content
    return Response(
        content=body,
        media_type=media_types.get(report.format, "text/plain"),
        headers={"Content-Disposition": f'inline; filename="{report.id}.{report.format}"'},
    )


# --- Phase 10: tenant quota and credential rotation (bounded slice) ------ #


@router.get("/tenant/quota", response_model=schemas.QuotaOut)
def get_tenant_quota(
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.QuotaOut:
    return schemas.QuotaOut.model_validate(
        quotas_service.quota_status(session, tenant_id=principal.tenant_id)
    )


@router.put("/tenant/quota", response_model=schemas.QuotaOut)
def set_tenant_quota(
    body: schemas.QuotaSetIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.QuotaOut:
    quotas_service.set_monthly_scan_cap(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        cap=body.max_scans_per_month,
    )
    session.commit()
    return schemas.QuotaOut.model_validate(
        quotas_service.quota_status(session, tenant_id=principal.tenant_id)
    )


@router.get("/tenant/rate-limit", response_model=schemas.RateLimitOut)
def get_tenant_rate_limit(
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RateLimitOut:
    return schemas.RateLimitOut.model_validate(
        rate_limit_service.rate_limit_status(session, tenant_id=principal.tenant_id)
    )


@router.put("/tenant/rate-limit", response_model=schemas.RateLimitOut)
def set_tenant_rate_limit(
    body: schemas.RateLimitSetIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RateLimitOut:
    rate_limit_service.set_per_minute_cap(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        cap=body.max_scans_per_minute,
    )
    session.commit()
    return schemas.RateLimitOut.model_validate(
        rate_limit_service.rate_limit_status(session, tenant_id=principal.tenant_id)
    )


@router.get("/tenant/retention", response_model=schemas.RetentionOut)
def get_tenant_retention(
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RetentionOut:
    return schemas.RetentionOut.model_validate(
        retention_service.retention_status(session, tenant_id=principal.tenant_id)
    )


@router.put("/tenant/retention", response_model=schemas.RetentionOut)
def set_tenant_retention(
    body: schemas.RetentionSetIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.RetentionOut:
    retention_service.set_retention_days(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        days=body.evidence_retention_days,
    )
    session.commit()
    return schemas.RetentionOut.model_validate(
        retention_service.retention_status(session, tenant_id=principal.tenant_id)
    )


@router.post("/tenant/agent-enroll", response_model=schemas.AgentEnrollOut, status_code=201)
def enroll_agent(
    body: schemas.AgentEnrollIn,
    request: Request,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.AgentEnrollOut:
    record, plaintext = identity.enroll_local_agent(
        session, tenant_id=principal.tenant_id, role=body.role
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="agent.enroll",
        object_type="credential",
        object_id=record.id,
        detail={"role": record.role},
    )
    session.commit()
    return schemas.AgentEnrollOut(
        credential_id=record.id,
        api_key=plaintext,
        role=record.role,
        tenant_id=principal.tenant_id,
        api_base=str(request.base_url).rstrip("/"),
        note="One-time API key for the Local Agent. Store it in agent.env (mode 0600).",
    )


@router.post("/credentials/{credential_id}/rotate", response_model=schemas.CredentialIssuedOut)
def rotate_credential(
    credential_id: str,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.CredentialIssuedOut:
    record, plaintext = quotas_service.rotate_credential(
        session,
        tenant_id=principal.tenant_id,
        credential_id=credential_id,
        actor=principal.actor,
    )
    session.commit()
    return schemas.CredentialIssuedOut(
        credential_id=record.id,
        api_key=plaintext,
        role=record.role,
        note="New key returned once. The old key is revoked.",
    )


@router.post("/credentials/{credential_id}/revoke")
def revoke_credential(
    credential_id: str,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> dict[str, str]:
    quotas_service.revoke_credential(
        session,
        tenant_id=principal.tenant_id,
        credential_id=credential_id,
        actor=principal.actor,
    )
    session.commit()
    return {"credential_id": credential_id, "status": "revoked"}


# --- Phase 10 exit: billing ledger (ADR-0022) ------------------------------- #
#
# Records charges, invoices, and payments. No provider charge happens
# here; a payment provider is an owner decision (§25). Reads use the
# audit role set; writes are tenant-admin only.


@router.put("/tenant/billing/pricing", response_model=schemas.BillingPricingOut)
def set_billing_pricing(
    body: schemas.BillingPricingIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.BillingPricingOut:
    tenant = billing.configure_pricing(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        unit_price_minor=body.unit_price_minor,
        currency=body.currency,
        unit=body.unit,
    )
    session.commit()
    return schemas.BillingPricingOut(
        billing_unit_price_minor=tenant.billing_unit_price_minor,
        billing_currency=tenant.billing_currency,
        billing_unit=tenant.billing_unit,
    )


@router.post("/tenant/billing/invoices", response_model=schemas.InvoiceOut)
def generate_invoice(
    body: schemas.InvoiceGenerateIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.InvoiceOut:
    invoice, _created = billing.generate_invoice(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        period=body.period,
    )
    session.commit()
    return schemas.InvoiceOut.model_validate(billing.invoice_view(session, invoice))


@router.get("/tenant/billing/invoices", response_model=list[schemas.InvoiceOut])
def list_invoices(
    principal: Principal = Depends(_billing_read_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.InvoiceOut]:
    return [
        schemas.InvoiceOut.model_validate(billing.invoice_view(session, item))
        for item in billing.list_invoices(session, tenant_id=principal.tenant_id)
    ]


@router.get("/tenant/billing/invoices/{invoice_id}/document")
def get_invoice_document(
    invoice_id: str,
    principal: Principal = Depends(_billing_read_access),
    session: Session = Depends(authenticated_session),
) -> Response:
    document = billing.invoice_document(
        session, tenant_id=principal.tenant_id, invoice_id=invoice_id
    )
    body = pdf_service.render_invoice_pdf(document)
    return Response(
        content=body,
        media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="{invoice_id}.pdf"'},
    )


@router.post("/tenant/billing/invoices/{invoice_id}/issue", response_model=schemas.InvoiceOut)
def issue_invoice(
    invoice_id: str,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.InvoiceOut:
    invoice = billing.issue_invoice(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        invoice_id=invoice_id,
    )
    session.commit()
    return schemas.InvoiceOut.model_validate(billing.invoice_view(session, invoice))


@router.post("/tenant/billing/invoices/{invoice_id}/payments", response_model=schemas.PaymentOut)
def record_payment(
    invoice_id: str,
    body: schemas.PaymentCreateIn,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.PaymentOut:
    payment = billing.record_payment(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        invoice_id=invoice_id,
        amount_minor=body.amount_minor,
        method=body.method,
        provider_ref=body.provider_ref,
    )
    session.commit()
    return schemas.PaymentOut(
        id=payment.id,
        invoice_id=payment.invoice_id,
        amount_minor=payment.amount_minor,
        currency=payment.currency,
        method=payment.method,
        provider_ref=payment.provider_ref,
        recorded_at=as_utc(payment.recorded_at).isoformat(),
    )


def list_adapters(
    _: Principal = Depends(_read_access),
) -> list[str]:
    from sentriqon_api.scanning.registry import list_adapters as _list

    return [adapter.plugin_id for adapter in _list()]


# --- Phase 4: artifact intake ---------------------------------------------- #
#
# The bytes arrive as the raw request body, not multipart form data: this build
# ships no multipart parser. The filename is a query parameter; the package
# kind is still detected from the package shape, never trusted from the client.
# Intake only validates, hashes and stores. Analysis runs in a worker.


@router.post("/artifacts", response_model=schemas.ArtifactOut, status_code=201)
async def upload_artifact(
    request: Request,
    filename: str = Query(min_length=1, max_length=255),
    kind: str | None = Query(default=None),
    target_id: str | None = Query(default=None),
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ArtifactOut:
    if target_id:
        targets.get_target(session, tenant_id=principal.tenant_id, target_id=target_id)
    stored = artifacts_service.ingest_artifact(
        session,
        tenant_id=principal.tenant_id,
        filename=filename,
        data=await request.body(),
        target_id=target_id,
        declared_kind=kind,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="artifact.upload",
        object_type="artifact",
        object_id=stored.artifact.id,
        detail={"kind": stored.artifact.kind, "sha256": stored.artifact.sha256},
    )
    session.commit()
    return schemas.ArtifactOut.model_validate(stored.artifact)


@router.get("/artifacts", response_model=list[schemas.ArtifactOut])
def list_artifacts(
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.ArtifactOut]:
    return [
        schemas.ArtifactOut.model_validate(item)
        for item in artifacts_service.list_artifacts(session, tenant_id=principal.tenant_id)
    ]


@router.get("/artifacts/{artifact_id}", response_model=schemas.ArtifactOut)
def get_artifact(
    artifact_id: str,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ArtifactOut:
    artifact = artifacts_service.get_artifact(
        session, tenant_id=principal.tenant_id, artifact_id=artifact_id
    )
    return schemas.ArtifactOut.model_validate(artifact)


# --- Phase 3: API / WebSocket inventory ------------------------------------ #


@router.post("/inventory", response_model=schemas.InventoryIngestOut, status_code=201)
def ingest_inventory(
    body: schemas.InventoryIngest,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.InventoryIngestOut:
    assets = inventory.ingest_document(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        text=body.document,
        kind=body.kind,
        source_name=body.source_name,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="inventory.ingest",
        object_type="target",
        object_id=body.target_id,
        detail={"kind": assets[0].kind if assets else body.kind, "operations": len(assets)},
    )
    session.commit()
    return schemas.InventoryIngestOut(
        kind=assets[0].kind if assets else (body.kind or ""),
        operations=len(assets),
        assets=[schemas.AssetOut.model_validate(asset) for asset in assets],
    )


@router.post("/ws-contracts", response_model=schemas.WsContractOut, status_code=201)
def store_ws_contract(
    body: schemas.WsContractCreate,
    principal: Principal = Depends(_write_access),
    session: Session = Depends(authenticated_session),
) -> schemas.WsContractOut:
    asset = inventory.store_ws_contract(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        contract=body.contract,
        source_name=body.source_name,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="ws_contract.store",
        object_type="target",
        object_id=body.target_id,
        detail={"url": asset.name},
    )
    session.commit()
    return schemas.WsContractOut.model_validate(asset)


@router.get("/targets/{target_id}/assets", response_model=list[schemas.AssetOut])
def list_target_assets(
    target_id: str,
    kind: str | None = Query(default=None),
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> list[schemas.AssetOut]:
    assets = inventory.list_assets(
        session, tenant_id=principal.tenant_id, target_id=target_id, kind=kind
    )
    return [schemas.AssetOut.model_validate(asset) for asset in assets]


@router.post("/auth-profiles", response_model=schemas.AuthProfileOut, status_code=201)
def create_auth_profile(
    body: schemas.AuthProfileCreate,
    principal: Principal = Depends(_admin_access),
    session: Session = Depends(authenticated_session),
) -> schemas.AuthProfileOut:
    profile = inventory.create_auth_profile(
        session,
        tenant_id=principal.tenant_id,
        target_id=body.target_id,
        name=body.name,
        secret_ref=body.secret_ref,
        header_name=body.header_name,
    )
    audit.record(
        session,
        tenant_id=principal.tenant_id,
        actor=principal.actor,
        action="auth_profile.create",
        object_type="auth_profile",
        object_id=profile.id,
        detail={"name": profile.name, "secret_ref": profile.secret_ref},
    )
    session.commit()
    return schemas.AuthProfileOut.model_validate(profile)


@router.get("/plugins", response_model=list[schemas.PluginOut])
def list_plugins(
    _: Principal = Depends(_read_access),
) -> list[schemas.PluginOut]:
    from sentriqon_api.scanning.registry import list_adapters

    plugins: list[schemas.PluginOut] = []
    for adapter in list_adapters():
        health = adapter.health()
        plugins.append(
            schemas.PluginOut(
                plugin_id=health.plugin_id,
                name=adapter.name,
                version=health.version,
                available=health.available,
                detail=health.detail,
                capabilities=list(adapter.capabilities),
            )
        )
    return plugins


# --- Phase 8: saved-record threat lookup and drafts (read-only) ---------- #


@router.post("/threat-lookup", response_model=schemas.ThreatLookupOut)
def threat_lookup(
    body: schemas.ThreatLookupIn,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.ThreatLookupOut:
    from sentriqon_api.services import threats as threats_service

    finding, matches = threats_service.lookup_for_finding(
        session,
        tenant_id=principal.tenant_id,
        finding_id=body.finding_id,
        threat_artifact_id=body.threat_artifact_id,
        sbom_artifact_id=body.sbom_artifact_id,
        artifact_id=body.artifact_id,
    )
    views = [threats_service.match_view(m) for m in matches]
    return schemas.ThreatLookupOut(
        finding_id=finding.id,
        matches=[schemas.ThreatMatchOut.model_validate(v) for v in views],
        note=threats_service.NOTE,
    )


@router.post("/finding-drafts", response_model=schemas.FindingDraftOut)
def finding_draft(
    body: schemas.FindingDraftIn,
    principal: Principal = Depends(_read_access),
    session: Session = Depends(authenticated_session),
) -> schemas.FindingDraftOut:
    from sentriqon_api.services import threats as threats_service

    draft = threats_service.draft_for(
        session,
        tenant_id=principal.tenant_id,
        finding_id=body.finding_id,
        threat_artifact_id=body.threat_artifact_id,
        sbom_artifact_id=body.sbom_artifact_id,
        artifact_id=body.artifact_id,
    )
    return schemas.FindingDraftOut(
        finding_id=draft.finding_id,
        title=draft.title,
        status_note=draft.status_note,
        summary=draft.summary,
        impact=draft.impact,
        remediation=draft.remediation,
        missing=list(draft.missing),
        evidence_sha256=draft.evidence_sha256,
        match_count=draft.match_count,
        note=threats_service.NOTE,
    )
