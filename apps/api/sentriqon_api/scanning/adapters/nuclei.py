"""ProjectDiscovery Nuclei adapter with bounded rate limits.

Runs inside the ADR-0020 scoped sandbox: the tool reaches the
target only through the host egress proxy, which re-checks every
destination through the guard. Templates are host-fetched and
bound read-only; no template update runs inside a scan.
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

#: Host folder of pre-fetched nuclei templates (ADR-0020). Bound
#: read-only at /ro/nuclei-templates in the sandbox.
NUCLEI_TEMPLATES_DIR = Path.home() / ".local" / "sentriqon-tools" / "nuclei-templates"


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

    def build_argv(self, job: JobSpec, output_path: str, proxy_url: str | None = None) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "nuclei is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        argv = [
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
            "-dr",
        ]
        templates = NUCLEI_TEMPLATES_DIR
        if templates.is_dir():
            argv.extend(["-templates", str(templates)])
        if proxy_url:
            argv.extend(["-proxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Guard first, so an out-of-scope target is refused by the guard
        # before any run (ADR-0020).
        guard.check_url(self.prepare_job(job)["target_url"])
        with tempfile.TemporaryDirectory(prefix="nuclei-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "nuclei.jsonl")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, report_path, proxy.url)
                result = run_sandboxed(
                    argv,
                    tool_path=Path(argv[0]),
                    work_dir=tmp_path,
                    ro_dir=NUCLEI_TEMPLATES_DIR if NUCLEI_TEMPLATES_DIR.is_dir() else None,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            text = Path(report_path).read_text(encoding="utf-8", errors="replace")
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
