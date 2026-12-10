"""API inventory adapter: turns the approved inventory into findings (§5.2)."""

from __future__ import annotations

from typing import Any

from sentriqon_api.scanning.api_inventory import analyse_operations
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard


class ApiInventoryAdapter(ScannerAdapter):
    plugin_id = "api-inventory"
    name = "Sentriqon API inventory"
    version = "1.0.0"
    asset_types = ("api", "web")
    capabilities = ("api_inventory", "schema_review")

    def health(self) -> AdapterHealth:
        return AdapterHealth(self.plugin_id, True, self.version, "in-process analyser")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("API inventory needs at least one in-scope host or URL prefix")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "operations": len(job.inventory),
            "kinds": sorted({op.kind for op in job.inventory}),
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        base_url = (
            job.url_prefixes[0].rstrip("/") if job.url_prefixes else f"https://{job.hosts[0]}"
        )
        guard.check_url(base_url)
        return analyse_operations(list(job.inventory), base_url=base_url)
