"""TLS configuration adapter (testssl.sh).

Runs testssl.sh with a fixed argv and maps non-OK ``scanResult`` entries to
findings. Unavailable unless testssl.sh is present in the worker image.
Runs inside the ADR-0020 scoped sandbox through the host egress proxy
(``--proxy``); multi-file bind for etc/ + bin/ (phase 3 step 4).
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
from sentriqon_api.scanning.proxy import ScopedProxy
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

    def build_argv(self, job: JobSpec, report_path: str, proxy_url: str | None = None) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "testssl.sh is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        argv = [
            binary,
            "--jsonfile",
            report_path,
            "--quiet",
            "--severity",
            "LOW",
        ]
        if proxy_url:
            argv.extend(["--proxy", proxy_url.removeprefix("http://")])
        argv.append(str(self.prepare_job(job)["target"]))
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Guard first (ADR-0020), then run through the scoped proxy.
        target = str(self.prepare_job(job)["target"])
        guard.check_url(f"https://{target}")
        with tempfile.TemporaryDirectory(prefix="tls-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "tls.json")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, report_path, proxy.url)
                result = run_sandboxed(
                    argv,
                    tool_path=Path(argv[0]),
                    work_dir=tmp_path,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                    tool_dir=True,
                )
            if result.returncode not in {0, 1}:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            report = Path(report_path)
            if not report.is_file():
                raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
            data = json.loads(report.read_text(encoding="utf-8"))
        return parse_testssl_report(data)


def parse_testssl_report(data: Any) -> list[RawFinding]:
    # testssl --jsonfile writes a flat JSON *array* of finding objects,
    # each carrying its own targetHost/port fields. (An older shape
    # wrapped findings in a scanResult dict; tolerate only the array.)
    if not isinstance(data, list):
        return []
    findings: list[RawFinding] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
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
                affected_location=f"{entry.get('targetHost', '')}:{entry.get('port', '')}".strip(
                    ":"
                ),
                description=str(entry.get("finding", "")),
                standard_refs=["OWASP-ASVS-5.0:9.1"],
                evidence=str(entry.get("finding", "")),
                raw={"id": entry.get("id")},
            )
        )
    return findings
