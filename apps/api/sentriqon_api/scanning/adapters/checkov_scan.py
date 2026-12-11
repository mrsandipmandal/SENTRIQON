"""Checkov adapter (spec §5.9).

Builds a fixed argv list and parses Checkov JSON. The adapter is unavailable
unless a ``checkov`` binary is installed in the worker image. It scans only an
uploaded artifact path resolved by the worker. It never contacts a cloud
account and never applies an infrastructure change.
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


class CheckovAdapter(ScannerAdapter):
    plugin_id = "checkov"
    name = "Checkov"
    version = "3.2.0"
    asset_types = ("cloud", "source")
    capabilities = ("iac_policy_scan", "kubernetes_manifest_scan", "dockerfile_scan")
    limitations = (
        "Runs only when checkov is installed in the worker image.",
        "Scans only stored worker artifact paths; no cloud account is contacted.",
        "No infrastructure change is applied.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "checkov not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("Checkov requires at least one uploaded artifact")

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
            "Checkov is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        if not job.artifacts:
            raise ValueError("Checkov requires at least one uploaded artifact")
        return [
            binary,
            "-d",
            job.artifacts[0].path,
            "--framework",
            "all",
            "-o",
            "json",
            "--output-file-path",
            report_path,
            "--quiet",
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard
        self.validate_config(job)
        with tempfile.TemporaryDirectory(prefix="checkov-") as tmp:
            report_path = str(Path(tmp) / "checkov.json")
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
        return parse_checkov_report(data)


def _iter_results(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        return [data]
    return []


def parse_checkov_report(data: Any) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for report in _iter_results(data):
        results = report.get("results", {}) if isinstance(report, dict) else {}
        failed = results.get("failed_checks", []) if isinstance(results, dict) else []
        for check in failed or []:
            if not isinstance(check, dict):
                continue
            severity = _SEVERITY.get(str(check.get("severity", "UNKNOWN")).lower(), "info")
            resource = str(check.get("resource", "unknown resource"))
            file_path = str(check.get("file_path", ""))
            location = f"artifact:{file_path}#{resource}" if file_path else f"artifact:#{resource}"
            findings.append(
                RawFinding(
                    title=str(check.get("check_name", "Checkov finding")),
                    category="iac_misconfiguration",
                    severity=severity,
                    confidence="high",
                    affected_location=location,
                    description=str(
                        check.get("check_result", {}).get("result", "")
                        if isinstance(check.get("check_result"), dict)
                        else check.get("guideline", "")
                    ),
                    standard_refs=["CIS-BENCHMARK"],
                    evidence=f"{check.get('check_id', '')} {resource}".strip(),
                    raw={"check_id": check.get("check_id")},
                )
            )
    return findings
