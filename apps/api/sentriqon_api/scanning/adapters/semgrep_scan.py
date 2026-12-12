"""Semgrep adapter (spec §5.10).

Builds a fixed argv list and parses Semgrep JSON. The adapter is unavailable
unless a ``semgrep`` binary is installed in the worker image. It scans only an
uploaded artifact path resolved by the worker with the committed local
ruleset (``scanning/rules/semgrep/``). It never runs a supplied rule path,
the registry ``auto`` config, or an arbitrary command from a client.

Upstream ``--config auto`` cannot run with metrics off and needs registry
access, so the offline local ruleset is the supported path (lab-verified).
Metrics stay off and the rules file binds read-only.

``execute`` mirrors the Checkov/Trivy directory-scan shape: the stored
artifact file binds read-only as ``/input/<name>`` and the host unpacks it
safely into ``/work/input``, then rewrites the scan path to ``/work/input``.
Semgrep needs the whole unpacked tree; a single-file bind cannot express it.
The host unpack uses ``read_source_archive``, which refuses links, devices,
oversize members and unsafe ``..`` names before anything is written.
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

#: Committed offline ruleset, bound read-only in the sandbox (never a
#: client-supplied path).
RULES_PATH = (
    Path(__file__).resolve().parent.parent / "rules" / "semgrep" / "sentriqon-baseline.yaml"
)


class SemgrepAdapter(ScannerAdapter):
    plugin_id = "semgrep"
    name = "Semgrep"
    version = "1.80.0"
    asset_types = ("source",)
    capabilities = ("sast_pattern_scan",)
    limitations = (
        "Runs only when semgrep is installed in the worker image.",
        "Uses the committed offline ruleset on a stored artifact path only.",
        "No registry config, supplied rule, script, or build command runs.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "semgrep not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("Semgrep requires at least one uploaded artifact")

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
            "Semgrep is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        if not job.artifacts:
            raise ValueError("Semgrep requires at least one uploaded artifact")
        return [
            binary,
            "scan",
            "--config",
            str(RULES_PATH),
            "--metrics=off",
            "--disable-version-check",
            "--json",
            "--output",
            report_path,
            "--",
            job.artifacts[0].path,
        ]

    def _prepare_unpacked(self, artifact_path: Path, dest: Path) -> None:
        """Unpack a source archive into ``dest`` for a directory scan.

        Reuses the safe reader: links, devices, oversize members and
        unsafe ``..`` names are refused before anything is written.
        Only regular files land on disk, under the lab caps.
        """
        members = read_source_archive(artifact_path.read_bytes())
        for member in members:
            target = dest / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(member.data)

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard
        self.validate_config(job)
        with tempfile.TemporaryDirectory(prefix="semgrep-") as tmp:
            tmp_path = Path(tmp)
            self._prepare_unpacked(Path(job.artifacts[0].path), tmp_path / "input")
            report_path = str(tmp_path / "semgrep.json")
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
                ro_dir=RULES_PATH.parent,
                timeout=job.max_duration_seconds,
                allow_unsandboxed=not load_settings().sandbox_binary_tools,
                tool_dir=True,
            )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        return parse_semgrep_report(data)


def _severity(value: Any) -> str:
    text = str(value or "info").lower()
    if text in {"critical", "high", "medium", "low", "info"}:
        return text
    if text == "error":
        return "high"
    if text == "warning":
        return "medium"
    return "info"


def parse_semgrep_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for result in data.get("results", []) or []:
        if not isinstance(result, dict):
            continue
        path = str(result.get("path", "unknown"))
        check_id = str(result.get("check_id", "semgrep"))
        start = result.get("start", {}) if isinstance(result.get("start"), dict) else {}
        line = start.get("line", "")
        location = f"artifact:{path}#{check_id}"
        if line:
            location = f"artifact:{path}:{line}#{check_id}"
        findings.append(
            RawFinding(
                title=f"Semgrep finding: {check_id}",
                category="source_code_pattern",
                severity=_severity(
                    result.get("extra", {}).get("severity")
                    if isinstance(result.get("extra"), dict)
                    else "info"
                ),
                confidence="medium",
                affected_location=location,
                description=str(
                    result.get("extra", {}).get("message", "")
                    if isinstance(result.get("extra"), dict)
                    else ""
                ),
                cwe_ids=[],
                standard_refs=["ISO27001-A.8.28"],
                evidence=f"{path}:{line} {check_id}".strip(),
                raw={"check_id": check_id},
            )
        )
    return findings
