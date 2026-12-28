"""MCP tool contracts (Phase 1 foundation).

These are the wire schemas for the MCP tools. ``sentriqon_scan_start`` accepts
ONLY the three approved fields and forbids extras, so raw commands, URLs or
arbitrary images can never be smuggled through (spec §7.5).

Threat lookup and remediation drafts follow the same rule: IDs only, extras
rejected, no free text, no deploy flags (spec §7.2, §10.4).
"""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Profile = Literal[
    "passive",
    "safe_active",
    "authenticated",
    "artifact_static",
    "lab_fuzz",
    "availability_controlled",
    "manual_assisted",
]


class RequestedWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: AwareDatetime
    end: AwareDatetime


class ScanPlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    scope_id: str
    asset_types: list[str] = Field(default_factory=list)
    profile: Profile = "passive"
    environment: str = "staging"
    auth_profile_ref: str | None = None
    include_plugins: list[str] = Field(default_factory=list)
    exclude_plugins: list[str] = Field(default_factory=list)
    requested_window: RequestedWindow | None = None


class ScanStartInput(BaseModel):
    """Narrow start contract. Extra fields are rejected by design."""

    model_config = ConfigDict(extra="forbid")

    plan_id: str
    approval_id: str
    idempotency_key: str


class ScanStatusOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    status: str
    plan_id: str


# --- threat lookup (sentriqon_threat_lookup, read-only) --------------------- #


class _FindingArtifacts(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    threat_artifact_id: str | None = None
    sbom_artifact_id: str | None = None
    # Legacy alias for threat_artifact_id. Kept so old callers still work.
    artifact_id: str | None = None


class ThreatLookupInput(_FindingArtifacts):
    """Saved-record lookup by finding. IDs only; no query text or URLs."""


class ThreatMatchOutput(BaseModel):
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


class ThreatLookupOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    matches: list[ThreatMatchOutput]
    note: str


# --- retest (sentriqon_retest_create, scope and approval checks) ---------- #


class RetestCreateInput(BaseModel):
    """Request a retest for one finding. IDs only; build_ref names the new build.

    No URLs, commands, or approval ids may be smuggled: the retest itself
    runs later through the normal gate (plan, approval, revalidation).
    """

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    build_ref: str = Field(min_length=1, max_length=500)


class RetestCreateOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retest_id: str
    finding_id: str
    status: str
    build_ref: str
    note: str


# --- report (sentriqon_report_generate) ----------------------------------- #


class ReportGenerateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    format: Literal["json", "html", "sarif", "csv", "pdf"] = "json"


class ReportGenerateOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: str
    scan_id: str
    format: str
    status: str
    sha256: str


# --- tenant quota status (sentriqon_quota_status, read-only) -------------- #


class QuotaStatusOutput(BaseModel):
    """Read-only quota view. Mirrors REST GET /tenant/quota."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    max_scans_per_month: int | None
    scans_used: int
    scans_remaining: int | None
    period_start: str


# --- remediation draft (sentriqon_remediation_generate, no deploy) ---------- #


class RemediationGenerateInput(_FindingArtifacts):
    """Draft-only request. No deploy, commit, or free-text override fields."""


class RemediationGenerateOutput(BaseModel):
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


# --- read-only list tools (IDs and enum filters only) ---------------------- #


class TargetsListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScopesListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str | None = Field(default=None, max_length=64)


class ScanPlansListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["awaiting_approval", "approved"] | None = None


class FindingsListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str | None = Field(default=None, max_length=64)
    severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    status: str | None = Field(default=None, max_length=30)


class ReportsListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str | None = Field(default=None, max_length=64)


class AuditListInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=50, ge=1, le=200)
