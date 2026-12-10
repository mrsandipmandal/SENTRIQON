"""MCP tool contracts (Phase 1 foundation).

These are the wire schemas for the MCP tools. ``sentriqon_scan_start`` accepts
ONLY the three approved fields and forbids extras, so raw commands, URLs or
arbitrary images can never be smuggled through (spec §7.5).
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
