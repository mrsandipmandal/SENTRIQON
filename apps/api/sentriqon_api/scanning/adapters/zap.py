"""OWASP ZAP adapter.

Builds an argv array (never a shell string) and parses a ZAP JSON report. The
adapter is unavailable unless a ZAP binary is installed in the worker image.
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

_RISK_TO_SEVERITY = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


class ZapAdapter(ScannerAdapter):
    plugin_id = "zap"
    name = "OWASP ZAP"
    version = "2.15.0"
    asset_types = ("web", "api")
    capabilities = ("passive_scan", "bounded_active_scan", "authenticated_scan")

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "zap-baseline.py not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("ZAP requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}"
        return {
            "target_url": target,
            "minutes": max(1, job.max_duration_seconds // 60),
            "ruleset": self.version,
        }

    def build_argv(self, job: JobSpec, report_path: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "ZAP is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        return [
            binary,
            "-t",
            str(spec["target_url"]),
            "-J",
            report_path,
            "-m",
            str(spec["minutes"]),
            "-I",
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        guard.check_url(self.prepare_job(job)["target_url"])
        refuse_network_tool(self.plugin_id)
        with tempfile.TemporaryDirectory(prefix="zap-") as tmp:
            report_path = str(Path(tmp) / "zap.json")
            argv = self.build_argv(job, report_path)
            # argv is a fixed, reviewed list; no shell, no user-controlled flags.
            subprocess.run(  # noqa: S603
                argv,
                check=True,
                shell=False,
                timeout=job.max_duration_seconds,
                capture_output=True,
            )
            data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        return parse_zap_report(data)


def parse_zap_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            risk = str(alert.get("riskdesc", alert.get("risk", "info"))).split(" ")[0]
            severity = _RISK_TO_SEVERITY.get(risk.lower(), "info")
            findings.append(
                RawFinding(
                    title=str(alert.get("name", "ZAP alert")),
                    category=str(alert.get("pluginid", "zap")),
                    severity=severity,
                    confidence=str(alert.get("confidence", "medium")).lower(),
                    affected_location=str(alert.get("url", site.get("name", ""))),
                    description=str(alert.get("desc", "")),
                    cwe_ids=[f"CWE-{alert['cweid']}"] if alert.get("cweid") else [],
                    standard_refs=["OWASP-ZAP"],
                    evidence=str(alert.get("evidence", "")),
                    raw={"pluginid": alert.get("pluginid")},
                )
            )
    return findings
