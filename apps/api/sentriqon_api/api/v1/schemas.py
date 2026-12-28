"""API request/response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

TargetKind = Literal[
    "web",
    "api",
    "websocket",
    "android",
    "ios",
    "windows",
    "macos",
    "network",
    "cloud",
    "source",
    "ai",
    "availability",
]
Profile = Literal[
    "passive",
    "safe_active",
    "authenticated",
    "artifact_static",
    "lab_fuzz",
    "availability_controlled",
    "manual_assisted",
]


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- targets --------------------------------------------------------------- #


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: TargetKind
    value: str = Field(min_length=1, max_length=2048)


class TargetOut(OrmModel):
    id: str
    kind: str
    value: str
    verification_status: str
    verification_token: str
    verified_at: datetime | None
    created_at: datetime


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observed_token: str = Field(min_length=1, max_length=64)


class TargetVerificationOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    token: str
    dns_txt_name: str
    dns_txt_value: str
    http_file_path: str
    http_file_content: str
    http_meta_tag: str
    verified_at: str | None = None


# --- scopes / authorization ------------------------------------------------ #


class ScopeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    hosts: list[str] = Field(min_length=1)
    url_prefixes: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    environment: str
    exclusions: list[str] = Field(default_factory=list)
    allowed_test_categories: list[str] = Field(default_factory=list)
    max_requests_per_second: int = Field(gt=0, le=1000)
    max_concurrency: int = Field(gt=0, le=200)
    max_duration_seconds: int = Field(gt=0, le=86400)
    allow_private: bool = False
    expires_at: AwareDatetime


class ScopeOut(OrmModel):
    id: str
    target_id: str
    hosts: list[str]
    url_prefixes: list[str]
    ports: list[int]
    environment: str
    exclusions: list[str]
    allowed_test_categories: list[str]
    max_requests_per_second: int
    max_concurrency: int
    max_duration_seconds: int
    allow_private: bool
    status: str
    expires_at: datetime
    created_at: datetime


class ScopeCheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    scope_id: str | None = None


class ScopeCheckOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    allowed: bool
    scope_id: str | None
    code: str
    detail: str


class AuthorizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    evidence_ref: str = Field(min_length=1, max_length=1024)
    expires_at: AwareDatetime


class AuthorizationOut(OrmModel):
    id: str
    target_id: str
    evidence_ref: str
    expires_at: datetime
    created_at: datetime


# --- plans / approvals ----------------------------------------------------- #


class PlanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    scope_id: str
    profile: Profile = "passive"
    environment: str = "staging"
    adapter_ids: list[str] | None = None
    auth_profile_id: str | None = None
    artifact_ids: list[str] | None = None


class PlanOut(OrmModel):
    id: str
    target_id: str
    scope_id: str
    profile: str
    environment: str
    adapter_ids: list[str]
    artifact_ids: list[str] = []
    auth_profile_id: str | None
    status: str
    created_at: datetime


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expires_at: AwareDatetime


class ApprovalOut(OrmModel):
    id: str
    plan_id: str
    scope_id: str
    approver_id: str
    status: str
    expires_at: datetime
    created_at: datetime


# --- scans ----------------------------------------------------------------- #


class ScanStartIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    approval_id: str
    idempotency_key: str = Field(min_length=1, max_length=200)


class ScanOut(OrmModel):
    id: str
    plan_id: str
    approval_id: str
    status: str
    idempotency_key: str
    created_at: datetime


class AuditOut(OrmModel):
    id: str
    actor: str
    action: str
    object_type: str
    object_id: str
    detail: dict[str, object]
    created_at: datetime


# --- findings / reports ---------------------------------------------------- #


class EvidenceOut(OrmModel):
    id: str
    kind: str
    excerpt: str
    sha256: str
    created_at: datetime


class FindingOut(OrmModel):
    id: str
    scan_id: str
    target_id: str
    title: str
    category: str
    severity: str
    confidence: str
    status: str
    assignee_id: str | None = None
    due_at: datetime | None = None
    affected_location: str
    description: str
    cwe_ids: list[str]
    standard_refs: list[str]
    tool_provenance: dict[str, object]
    first_seen: datetime
    last_seen: datetime


class FindingDetailOut(FindingOut):
    evidence: list[EvidenceOut] = []
    remediations: list[RemediationOut] = []
    retests: list[RetestOut] = []


class FindingDiffOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_scan_id: str
    new_scan_id: str
    new: list[FindingOut]
    fixed: list[FindingOut]
    persisting: list[FindingOut]
    counts: dict[str, int]


class FindingTransitionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(min_length=1, max_length=30)


class FindingAssignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assignee_id: str | None = None
    due_at: AwareDatetime | None = None


class RemediationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=8000)


class RemediationOut(OrmModel):
    id: str
    finding_id: str
    status: str
    summary: str
    created_by: str
    created_at: datetime


class RetestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    build_ref: str = Field(min_length=1, max_length=500)


class RetestOut(OrmModel):
    id: str
    finding_id: str
    scan_id: str | None
    build_ref: str
    status: str
    result_note: str
    requested_by: str
    created_at: datetime
    decided_at: datetime | None


class RetestDecideIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Literal["passed", "failed", "waived"]
    scan_id: str | None = None


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    format: Literal["json", "html", "sarif", "csv", "pdf"] = "json"


class ReportOut(OrmModel):
    id: str
    scan_id: str
    format: str
    status: str
    sha256: str
    created_at: datetime


# --- tenant quota and credential rotation (Phase 10) ----------------------- #


class QuotaOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    max_scans_per_month: int | None
    scans_used: int
    scans_remaining: int | None
    period_start: str


class QuotaSetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_scans_per_month: int | None = Field(default=None, ge=1, le=100_000)


class RateLimitOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    max_scans_per_minute: int | None
    scans_used_this_minute: int
    scans_remaining_this_minute: int | None
    period_start: str


class RateLimitSetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_scans_per_minute: int | None = Field(default=None, ge=1, le=10_000)


class RetentionOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    evidence_retention_days: int


class RetentionSetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_retention_days: int = Field(ge=1, le=3650)


class CredentialIssuedOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential_id: str
    api_key: str
    role: str
    note: str


class AgentEnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["security_analyst", "security_lead"] = "security_analyst"


class AgentEnrollOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential_id: str
    api_key: str
    role: str
    tenant_id: str
    api_base: str
    note: str


# --- billing ledger (Phase 4 step 3; ADR-0022) ----------------------------- #


class BillingPricingIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unit_price_minor: int = Field(ge=0, le=100_000_000)
    currency: str | None = Field(default=None, min_length=3, max_length=3)
    unit: Literal["scan"] | None = None


class BillingPricingOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    billing_unit_price_minor: int
    billing_currency: str
    billing_unit: str


class InvoiceGenerateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    period: AwareDatetime | None = None


class InvoiceOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    period_key: str
    status: str
    unit: str
    currency: str
    unit_price_minor: int
    quantity: int
    amount_minor: int
    paid_minor: int
    balance_minor: int
    paid_at: str | None
    period_start: str
    period_end: str
    created_at: str


class PaymentCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    amount_minor: int = Field(gt=0)
    method: str = Field(default="manual", min_length=1, max_length=40)
    provider_ref: str | None = Field(default=None, max_length=200)


class PaymentOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    invoice_id: str | None
    amount_minor: int
    currency: str
    method: str
    provider_ref: str | None
    recorded_at: str


# --- artifacts (Phase 4) --------------------------------------------------- #


class ArtifactOut(OrmModel):
    """Intake record. Storage path and bytes are never exposed."""

    id: str
    target_id: str | None
    filename: str
    kind: str
    media_type: str
    sha256: str
    size_bytes: int
    status: str
    created_at: datetime


# --- API / WebSocket inventory (Phase 3) ----------------------------------- #


class InventoryIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    kind: Literal["openapi", "graphql", "proto"] | None = None
    document: str = Field(min_length=1, max_length=2_000_000)
    source_name: str = ""


class AssetOut(OrmModel):
    id: str
    target_id: str
    kind: str
    name: str
    auth_required: bool
    detail: dict[str, object]
    source: str
    created_at: datetime


class InventoryIngestOut(BaseModel):
    kind: str
    operations: int
    assets: list[AssetOut]


class WsContractCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    contract: dict[str, object]
    source_name: str = ""


class WsContractOut(OrmModel):
    id: str
    target_id: str
    kind: str
    name: str
    auth_required: bool
    detail: dict[str, object]
    source: str
    created_at: datetime


class AuthProfileCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    name: str = Field(min_length=1, max_length=120)
    secret_ref: str = Field(min_length=1, max_length=500)
    header_name: str = "Authorization"


class AuthProfileOut(OrmModel):
    id: str
    target_id: str
    name: str
    header_name: str
    secret_ref: str
    created_at: datetime


class ThreatLookupIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    threat_artifact_id: str | None = None
    sbom_artifact_id: str | None = None
    # Legacy alias for threat_artifact_id. Kept so old callers still work.
    artifact_id: str | None = None


class ThreatMatchOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str
    source: str
    title: str
    severity: str
    match_kind: str
    matched_id: str
    component: str
    in_kev: bool
    epss_score: float | None = None
    cvss_score: float | None = None
    note: str


class ThreatLookupOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    matches: list[ThreatMatchOut]
    note: str


class FindingDraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    threat_artifact_id: str | None = None
    sbom_artifact_id: str | None = None
    # Legacy alias for threat_artifact_id. Kept so old callers still work.
    artifact_id: str | None = None


class FindingDraftOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    title: str
    status_note: str
    summary: str
    impact: str
    remediation: str
    missing: list[str]
    evidence_sha256: str
    match_count: int
    note: str


class PluginOut(BaseModel):
    plugin_id: str
    name: str
    version: str
    available: bool
    detail: str
    capabilities: list[str]
