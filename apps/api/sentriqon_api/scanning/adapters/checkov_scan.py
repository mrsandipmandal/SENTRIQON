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
from sentriqon_api.scanning.artifacts.source_archive import read_source_archive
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
        # Checkov scans a directory. The artifact file binds read-only
        # as /input/<name>; the host unpacks it into /work/input, and
        # `execute` rewrites the scan path to /work/input.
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
            "--soft-fail",
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard
        self.validate_config(job)
        with tempfile.TemporaryDirectory(prefix="checkov-") as tmp:
            tmp_path = Path(tmp)
            _unpack_artifact(Path(job.artifacts[0].path), tmp_path / "input")
            report_path = str(tmp_path / "checkov.json")
            argv = self.build_argv(job, report_path)
            scan_argv = [
                str(tmp_path / "input") if token == job.artifacts[0].path else token
                for token in argv
            ]
            result = run_sandboxed(
                scan_argv,
                tool_path=Path(scan_argv[0]),
                work_dir=tmp_path,
                input_path=Path(job.artifacts[0].path),
                timeout=job.max_duration_seconds,
                allow_unsandboxed=not load_settings().sandbox_binary_tools,
            )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            data = json.loads(_read_checkov_report(tmp_path, Path(report_path)))
        return parse_checkov_report(data)


def _unpack_artifact(artifact_path: Path, dest: Path) -> None:
    """Unpack the stored artifact into ``dest`` for a directory scan.

    Reuses the supply-chain reader: links, devices, oversize
    members, and unsafe ``..`` names are refused before anything is
    written. Only regular files land on disk, under the lab caps
    (10k members, 8 MiB per file, 64 MiB total).
    """
    members = read_source_archive(artifact_path.read_bytes())
    for member in members:
        target = dest / member.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(member.data)


def _read_checkov_report(work_dir: Path, report_path: Path) -> str:
    """Read the JSON report Checkov wrote under ``/work``.

    Real Checkov 3.2.0 treats ``--output-file-path`` as a directory:
    it writes ``<report_path>/results_json.json``. When the report
    file itself exists, read it; otherwise read that nested file.
    Both paths stay inside the run work directory.

    The fixed argv carries ``--soft-fail``: real Checkov exits 1
    when it finds failed checks, which is a normal result, not a
    run failure. Only a non-zero exit without ``--soft-fail``
    (missing report, crash) is treated as a failure by ``execute``.
    """
    if report_path.is_file():
        return report_path.read_text(encoding="utf-8")
    nested = work_dir / report_path.name / "results_json.json"
    return nested.read_text(encoding="utf-8")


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
