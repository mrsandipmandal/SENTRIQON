"""TLS configuration adapter (testssl.sh).

Runs testssl.sh with a fixed argv and maps non-OK ``scanResult`` entries to
findings. Unavailable unless testssl.sh is present in the worker image.
"""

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

_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "warn": "medium",
}


class TlsAdapter(ScannerAdapter):
    plugin_id = "tls"
    name = "testssl.sh"
    version = "3.2.3"
    asset_types = ("web", "api", "network")
    capabilities = ("tls_configuration",)

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "testssl.sh not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts and not job.url_prefixes:
            raise ValueError("TLS checks require an in-scope host")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        host = job.hosts[0] if job.hosts else job.url_prefixes[0]
        port = job.ports[0] if job.ports else 443
        return {"target": f"{host}:{port}"}

    def build_argv(self, job: JobSpec, report_path: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "testssl.sh is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        return [
            binary,
            "--jsonfile",
            report_path,
            "--quiet",
            "--severity",
            "low",
            str(self.prepare_job(job)["target"]),
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        target = str(self.prepare_job(job)["target"])
        guard.check_url(f"https://{target}")
        refuse_network_tool(self.plugin_id)
        with tempfile.TemporaryDirectory(prefix="tls-") as tmp:
            report_path = str(Path(tmp) / "tls.json")
            argv = self.build_argv(job, report_path)
            subprocess.run(  # noqa: S603
                argv,
                check=True,
                shell=False,
                timeout=job.max_duration_seconds,
                capture_output=True,
            )
            data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        return parse_testssl_report(data)


def parse_testssl_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for entry in data.get("scanResult", []):
        severity = str(entry.get("severity", "INFO")).lower()
        mapped = _SEVERITY.get(severity)
        if mapped is None:
            continue
        findings.append(
            RawFinding(
                title=str(entry.get("id", "TLS finding")),
                category="tls_configuration",
                severity=mapped,
                confidence="high",
                affected_location=str(data.get("targetHost", "")) + str(entry.get("port", "")),
                description=str(entry.get("finding", "")),
                standard_refs=["OWASP-ASVS-5.0:9.1"],
                evidence=str(entry.get("finding", "")),
                raw={"id": entry.get("id")},
            )
        )
    return findings
