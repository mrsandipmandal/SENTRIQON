"""ProjectDiscovery Nuclei adapter with bounded rate limits."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import refuse_network_tool
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)


class NucleiAdapter(ScannerAdapter):
    plugin_id = "nuclei"
    name = "ProjectDiscovery Nuclei"
    version = "3.3.0"
    asset_types = ("web", "api")
    capabilities = ("passive_scan", "bounded_active_scan")

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "nuclei not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Nuclei requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}"
        return {
            "target_url": target,
            "rate_limit": job.max_requests_per_second,
            "concurrency": job.max_concurrency,
            "timeout_seconds": job.max_duration_seconds,
        }

    def build_argv(self, job: JobSpec, output_path: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "nuclei is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        return [
            binary,
            "-u",
            str(spec["target_url"]),
            "-jsonl",
            "-o",
            output_path,
            "-rate-limit",
            str(spec["rate_limit"]),
            "-concurrency",
            str(spec["concurrency"]),
            "-disable-update-check",
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        guard.check_url(self.prepare_job(job)["target_url"])
        refuse_network_tool(self.plugin_id)
        with tempfile.TemporaryDirectory(prefix="nuclei-") as tmp:
            output_path = str(Path(tmp) / "nuclei.jsonl")
            argv = self.build_argv(job, output_path)
            subprocess.run(  # noqa: S603
                argv,
                check=True,
                shell=False,
                timeout=job.max_duration_seconds,
                capture_output=True,
            )
            report = Path(output_path)
            text = report.read_text(encoding="utf-8") if report.exists() else ""
        return parse_nuclei_jsonl(text)


def parse_nuclei_jsonl(text: str) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        classification = info.get("classification", {}) or {}
        cwe = classification.get("cwe-id") or []
        findings.append(
            RawFinding(
                title=str(info.get("name", "Nuclei finding")),
                category=str(item.get("template-id", "nuclei")),
                severity=str(info.get("severity", "info")).lower(),
                confidence="high",
                affected_location=str(item.get("matched-at", item.get("host", ""))),
                description=str(info.get("description", "")),
                cwe_ids=[str(c) for c in cwe],
                standard_refs=["NUCLEI-TEMPLATE"],
                evidence=str(item.get("matcher-name", "")),
                raw={"template_id": item.get("template-id")},
            )
        )
    return findings
