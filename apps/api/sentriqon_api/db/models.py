"""Phase 1 data model.

Every tenant-owned table carries ``tenant_id``. Repository/service functions
must always filter by the caller's tenant; see services/*.py. PostgreSQL
row-level security is added by migration ``b7c1d9e2a450`` (ADR-0021).
"""

from __future__ import annotations

import secrets
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from sentriqon_api.db.base import Base, utcnow


def new_id(prefix: str) -> str:
    """Generate a short, prefixed opaque identifier, e.g. ``tgt_ab12...``."""
    return f"{prefix}_{secrets.token_hex(8)}"


# --------------------------------------------------------------------------- #
# Identity and tenancy
# --------------------------------------------------------------------------- #


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("ten"))
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    #: Phase 10 billing-ready quota (§22, §16.1). Monthly cap on created
    #: scans. None means no cap. Enforced in services/scans.start_scan.
    max_scans_per_month: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Phase 10 per-minute scan-start cap (§16.1). None means no cap.
    max_scans_per_minute: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Evidence retention (ADR-0018; owner decision 365-day default in ADR-0027).
    #: Days to keep artifacts and evidence. Never empty: default 365 days.
    evidence_retention_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=365, server_default="365"
    )
    #: Billing unit price (Phase 4 step 3). Minor units (cents) per unit
    #: of ``billing_unit``; 0 means no charge is generated. Set by a tenant
    #: admin; no provider is charged by this system. See ADR-0022.
    billing_unit_price_minor: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    billing_currency: Mapped[str] = mapped_column(String(8), nullable=False, default="USD")
    billing_unit: Mapped[str] = mapped_column(String(40), nullable=False, default="scan")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("usr"))
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("tenant_id", "user_id", name="uq_membership"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("mem"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ApiCredential(Base):
    """API key metadata. Only a salted PBKDF2 hash is stored (spec §12.2)."""

    __tablename__ = "api_credentials"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("cred"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    role: Mapped[str] = mapped_column(String(40), nullable=False)
    lookup_id: Mapped[str] = mapped_column(String(24), nullable=False, unique=True, index=True)
    salt_hex: Mapped[str] = mapped_column(String(64), nullable=False)
    key_hash_hex: Mapped[str] = mapped_column(String(128), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# Targets, scope, authorization
# --------------------------------------------------------------------------- #


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("tgt"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    verification_token: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Scope(Base):
    __tablename__ = "scopes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("scp"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    hosts: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    url_prefixes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    ports: Mapped[list[int]] = mapped_column(JSON, nullable=False, default=list)
    environment: Mapped[str] = mapped_column(String(40), nullable=False)
    exclusions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    allowed_test_categories: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    max_requests_per_second: Mapped[int] = mapped_column(Integer, nullable=False)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False)
    max_duration_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    #: Private/link-local ranges are blocked by default (§8.3). A lab scope may
    #: opt in; the host allowlist still applies, so this cannot widen reach.
    allow_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    approver_id: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthorizationRecord(Base):
    """Engagement authorization evidence; not the same as target ownership."""

    __tablename__ = "authorization_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("aut"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    evidence_ref: Mapped[str] = mapped_column(String(1024), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# Planning, approval, execution
# --------------------------------------------------------------------------- #


class Artifact(Base):
    """An uploaded mobile/desktop artifact (bytes live outside the database).

    Intake stores the file unchanged and records its hash; nothing is executed.
    Parsing happens in a worker (spec §5.4, §5.5, §9.4).
    """

    __tablename__ = "artifacts"
    __table_args__ = (UniqueConstraint("tenant_id", "sha256", name="uq_artifact_sha256"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("art"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str | None] = mapped_column(
        ForeignKey("targets.id"), nullable=True, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    media_type: Mapped[str] = mapped_column(String(120), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_path: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="stored")
    #: Retention (§25.5; ADR-0018). Set at ingest from the tenant setting.
    #: The purge job uses it; a scan/report keeps its own row after purge.
    retention_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScanPlan(Base):
    __tablename__ = "scan_plans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("pln"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id"), nullable=False, index=True)
    profile: Mapped[str] = mapped_column(String(40), nullable=False)
    environment: Mapped[str] = mapped_column(String(40), nullable=False)
    adapter_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    artifact_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    auth_profile_id: Mapped[str | None] = mapped_column(
        ForeignKey("auth_profiles.id"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="awaiting_approval")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Approval(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("apr"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("scan_plans.id"), nullable=False, index=True)
    scope_id: Mapped[str] = mapped_column(ForeignKey("scopes.id"), nullable=False)
    approver_id: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="approved")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (UniqueConstraint("tenant_id", "idempotency_key", name="uq_scan_idempotency"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("scn"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    plan_id: Mapped[str] = mapped_column(ForeignKey("scan_plans.id"), nullable=False, index=True)
    approval_id: Mapped[str] = mapped_column(ForeignKey("approvals.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="queued")
    idempotency_key: Mapped[str] = mapped_column(String(200), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("aud"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    object_type: Mapped[str] = mapped_column(String(60), nullable=False)
    object_id: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )


# --------------------------------------------------------------------------- #
# Scanner output (Phase 2)
# --------------------------------------------------------------------------- #


class ToolRun(Base):
    """One adapter execution with pinned tool/ruleset provenance (spec §9.3)."""

    __tablename__ = "tool_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("run"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    plugin_id: Mapped[str] = mapped_column(String(80), nullable=False)
    plugin_version: Mapped[str] = mapped_column(String(40), nullable=False)
    ruleset_version: Mapped[str] = mapped_column(String(80), nullable=False, default="n/a")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Finding(Base):
    """Normalised, evidence-backed finding (spec §10.2)."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "scan_id", "fingerprint", name="uq_finding_fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("fnd"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="new")
    #: Phase 9 assignment (spec section 10.1, 15.2). Plain user id; membership
    #: is checked in the service layer when the assignment is made.
    assignee_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    affected_location: Mapped[str] = mapped_column(String(2048), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cwe_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    standard_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    tool_provenance: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingEvidence(Base):
    """Redacted evidence excerpt with a content hash (spec §10.3)."""

    __tablename__ = "finding_evidence"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("evd"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(40), nullable=False, default="request_response")
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Remediation(Base):
    """A proposed fix record for one finding (spec section 12.1, Phase 9).

    Proposals are records only. Nothing here deploys, commits, or pushes a
    fix (spec section 10.4); a human applies the change outside this platform.
    """

    __tablename__ = "remediations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("rem"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="proposed")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )


class Retest(Base):
    """A post-fix retest request for one finding (spec section 10.5, Phase 9).

    Creating a record sends no traffic. The check itself runs later through
    the normal gate: plan, approval, worker revalidation. ``scan_id`` links
    the completed retest scan when one exists.
    """

    __tablename__ = "retests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("ret"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id"), nullable=False, index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id"), nullable=True, index=True)
    build_ref: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="requested")
    result_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_by: Mapped[str] = mapped_column(String(120), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("rpt"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    format: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ready")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# --------------------------------------------------------------------------- #
# API / WebSocket discovery (Phase 3)
# --------------------------------------------------------------------------- #


class TargetAsset(Base):
    """One addressable thing inside a target: operation, method or contract.

    Assets come from customer-supplied contracts (§5.2) or a documented
    WebSocket workflow (§5.3). Nothing here is discovered by probing.
    """

    __tablename__ = "target_assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "target_id", "kind", "name", name="uq_target_asset"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("ast"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    name: Mapped[str] = mapped_column(String(400), nullable=False)
    auth_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    source: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Invoice(Base):
    """One billing period for a tenant (Phase 4 step 3 mechanics).

    Billing records only. No money moves here: a payment provider charge
    is outside this system until the owner picks one (§25). Amounts are
    integer minor units (cents) plus a currency code, taken from the
    tenant's configured unit price at generation time.
    """

    __tablename__ = "invoices"
    __table_args__ = (UniqueConstraint("tenant_id", "period_key", name="uq_invoice_period"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("inv"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    period_key: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="draft")
    unit: Mapped[str] = mapped_column(String(40), nullable=False, default="scan")
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="USD")
    unit_price_minor: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    quantity: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    amount_minor: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    paid_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Payment(Base):
    """One recorded payment against an invoice (Phase 4 step 3 mechanics).

    A record of money received, entered by an operator or a future
    provider webhook. This system never charges a card itself.
    """

    __tablename__ = "payments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("pay"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    invoice_id: Mapped[str | None] = mapped_column(
        ForeignKey("invoices.id"), nullable=True, index=True
    )
    amount_minor: Mapped[int] = mapped_column(Integer, nullable=False)
    currency: Mapped[str] = mapped_column(String(8), nullable=False, default="USD")
    method: Mapped[str] = mapped_column(String(40), nullable=False, default="manual")
    provider_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )


class AuthProfile(Base):
    """Named credential reference for authenticated testing (§12.1).

    Only a secret-manager reference is stored. A worker must resolve it out of
    band; nothing in this table can authenticate on its own, and no plaintext
    credential may ever be written here.
    """

    __tablename__ = "auth_profiles"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_auth_profile_name"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: new_id("autp"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    header_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Authorization")
    secret_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
