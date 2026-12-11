"""Trivy adapter (spec §5.9, §5.10).

Builds a fixed argv list and parses Trivy JSON. The adapter is unavailable
unless a ``trivy`` binary is installed in the worker image. It scans only an
uploaded artifact path resolved by the worker; it never pulls from a remote
registry and never accepts a client-supplied image reference.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import run_sandboxed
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
    "unknown": "info",
}


class TrivyAdapter(ScannerAdapter):
    plugin_id = "trivy"
    name = "Trivy"
    version = "0.58.0"
    asset_types = ("source", "cloud")
    capabilities = ("vulnerability_scan", "secret_scan", "config_scan", "sbom_generation")
    limitations = (
        "Runs only when trivy is installed in the worker image.",
        "Scans only stored worker artifact paths; no registry pull or remote clone.",
        "No image is built, pulled, or run.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "trivy not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("Trivy requires at least one uploaded artifact")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "path": item.path} for item in job.artifacts
            ]
        }

    def build_argv(self, job: JobSpec, report_path: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "Trivy is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        if not job.artifacts:
            raise ValueError("Trivy requires at least one uploaded artifact")
        return [
            binary,
            "fs",
            "--scanners",
            "vuln,secret,config",
            "--format",
            "json",
            "--output",
            report_path,
            "--",
            job.artifacts[0].path,
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard
        self.validate_config(job)
        with tempfile.TemporaryDirectory(prefix="trivy-") as tmp:
            report_path = str(Path(tmp) / "trivy.json")
            argv = self.build_argv(job, report_path)
            result = run_sandboxed(
                argv,
                tool_path=Path(argv[0]),
                work_dir=Path(tmp),
                input_path=Path(job.artifacts[0].path),
                timeout=job.max_duration_seconds,
                allow_unsandboxed=not load_settings().sandbox_binary_tools,
            )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        return parse_trivy_report(data)


def parse_trivy_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for vulnerability in result.get("Vulnerabilities", []) or []:
            severity = _SEVERITY.get(str(vulnerability.get("Severity", "UNKNOWN")).lower(), "info")
            cve = str(vulnerability.get("VulnerabilityID", "")) or "unknown CVE"
            pkg = str(vulnerability.get("PkgName", "unknown package"))
            installed = str(vulnerability.get("InstalledVersion", ""))
            fixed = str(vulnerability.get("FixedVersion", ""))
            findings.append(
                RawFinding(
                    title=f"{cve} in {pkg}",
                    category="dependency_vulnerability",
                    severity=severity,
                    confidence="high",
                    affected_location=f"artifact:{target}#{pkg}",
                    description=(
                        f"Trivy reports {cve} for {pkg}"
                        + (f" version {installed}" if installed else "")
                        + (f"; fixed in {fixed}" if fixed else "")
                        + "."
                    ),
                    cwe_ids=[],
                    standard_refs=["ISO27001-A.8.8"],
                    evidence=f"{cve} {pkg} {installed}".strip(),
                    raw={"cve": cve, "package": pkg},
                )
            )
        for secret in result.get("Secrets", []) or []:
            findings.append(
                RawFinding(
                    title="Trivy reported a possible secret",
                    category="source_secret_pattern",
                    severity="high",
                    confidence="medium",
                    affected_location=f"artifact:{target}#{secret.get('RuleID', 'secret')}",
                    description="Trivy reported a possible secret. Review and rotate it if real.",
                    cwe_ids=["CWE-798"],
                    evidence=str(secret.get("RuleID", "secret")),
                )
            )
        for misconfiguration in result.get("Misconfigurations", []) or []:
            findings.append(
                RawFinding(
                    title=str(misconfiguration.get("Title", "Trivy misconfiguration")),
                    category="iac_misconfiguration",
                    severity=_SEVERITY.get(
                        str(misconfiguration.get("Severity", "UNKNOWN")).lower(), "info"
                    ),
                    confidence="high",
                    affected_location=(
                        f"artifact:{target}#{misconfiguration.get('ID', 'misconfiguration')}"
                    ),
                    description=str(misconfiguration.get("Message", "")),
                    evidence=str(misconfiguration.get("Cause", "")),
                )
            )
    return findings
