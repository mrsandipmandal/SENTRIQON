"""Scanner adapter contract (spec §9.3).

Adapters are executed by a worker, never by the API or MCP process. The
contract is deliberately narrow: no raw command strings cross the boundary.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from sentriqon_api.scanning.egress import EgressGuard

if TYPE_CHECKING:  # inventory types import this module, so keep it one-way
    from sentriqon_api.scanning.api_inventory import InventoryOperation

SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
CONFIDENCES = frozenset({"confirmed", "high", "medium", "low"})


@dataclass(frozen=True)
class ArtifactRef:
    """An uploaded package resolved to a read-only path for a worker.

    ``path`` is derived from the database record, never from a client value, and
    the adapter re-verifies ``sha256`` before parsing.
    """

    id: str
    kind: str
    filename: str
    sha256: str
    size_bytes: int
    media_type: str
    path: str


@dataclass(frozen=True)
class JobSpec:
    """Immutable, scope-bounded job manifest."""

    scan_id: str
    tenant_id: str
    target_id: str
    profile: str
    environment: str
    hosts: tuple[str, ...]
    url_prefixes: tuple[str, ...]
    ports: tuple[int, ...]
    allowed_test_categories: tuple[str, ...]
    max_requests_per_second: int
    max_concurrency: int
    max_duration_seconds: int
    #: Inventory approved alongside the scope; adapters never read the database.
    inventory: tuple[InventoryOperation, ...] = ()
    #: Documented WebSocket message contract, when one was supplied.
    ws_contract: dict[str, Any] | None = None
    #: Name of the auth profile (secret reference only) for authenticated runs.
    auth_profile: str | None = None
    #: Uploaded mobile/desktop packages attached to the plan (Phase 4).
    artifacts: tuple[ArtifactRef, ...] = ()
    #: Explicit scope exclusions; excluded hosts/CIDRs never get findings (§8.2).
    exclusions: tuple[str, ...] = ()
    #: True only for a lab/local scope that opted in to private ranges (§8.3).
    allow_private: bool = False
    #: Resolved credential for the auth profile (worker only, never persisted).
    #: It is a ``(header_name, name, secret)`` tuple or None. The secret is
    #: resolved by the worker from the profile's ``secret_ref`` at run time
    #: and must never be logged, stored, or placed in an argv visible to
    #: other processes for long. Network adapters currently refuse in this
    #: slice, so the value is carried but not used to authenticate.
    auth_secret: tuple[str, str, str] | None = None


@dataclass
class RawFinding:
    """Adapter output before normalisation. Evidence is untrusted text."""

    title: str
    category: str
    severity: str
    confidence: str
    affected_location: str
    description: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    standard_refs: list[str] = field(default_factory=list)
    evidence: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AdapterHealth:
    plugin_id: str
    available: bool
    version: str
    detail: str = ""


class AdapterUnavailable(RuntimeError):
    """The upstream tool is not installed in this worker image."""


class ScannerAdapter(ABC):
    plugin_id: str
    name: str
    version: str
    asset_types: tuple[str, ...]
    capabilities: tuple[str, ...]
    #: What this adapter cannot conclude. Surfaced in report coverage (§22).
    limitations: tuple[str, ...] = ()

    @abstractmethod
    def health(self) -> AdapterHealth: ...

    @abstractmethod
    def validate_config(self, job: JobSpec) -> None: ...

    @abstractmethod
    def prepare_job(self, job: JobSpec) -> dict[str, Any]: ...

    @abstractmethod
    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]: ...

    def cancel(self) -> None:
        """Best-effort cancellation hook."""
        return None
