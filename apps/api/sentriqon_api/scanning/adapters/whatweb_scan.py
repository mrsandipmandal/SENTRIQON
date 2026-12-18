"""WhatWeb adapter (bounded web technology fingerprinting).

Aggression level 1 (passive, light) against the approved URL only,
through the scoped loopback proxy inside the sandbox.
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
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy
from sentriqon_api.scanning.sandbox import run_sandboxed
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)


class WhatwebAdapter(ScannerAdapter):
    plugin_id = "whatweb"
    name = "WhatWeb"
    version = "0.5.5"
    asset_types = ("web",)
    capabilities = ("technology_fingerprint",)
    limitations = (
        "Runs only when whatweb is installed in the worker image.",
        "Aggression level is fixed at 1 (passive).",
        "Fingerprints only the approved URL through the scoped proxy.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "whatweb not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("WhatWeb requires at least one in-scope URL or host")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
        return {
            "target_url": target,
            "threads": max(1, job.max_concurrency),
            "timeout_seconds": job.max_duration_seconds,
        }

    def _targets(self, job: JobSpec, guard: EgressGuard) -> str:
        self.validate_config(job)
        target = str(self.prepare_job(job)["target_url"])
        guard.check_url(target)
        return target

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        target = self._targets(job, guard)
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "whatweb is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-a",
            "1",
            "--color=never",
            "--no-errors",
            "--max-threads",
            str(spec["threads"]),
            "--log-json",
            output_path,
        ]
        if proxy_url:
            argv.extend(["--proxy", proxy_url])
        argv.append(target)
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        self._targets(job, guard)
        with tempfile.TemporaryDirectory(prefix="whatweb-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "whatweb.json")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, guard, report_path, proxy.url)
                result = run_sandboxed(
                    argv,
                    tool_path=Path(argv[0]),
                    work_dir=tmp_path,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                    tool_dir=True,
                )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            report = Path(report_path)
            if not report.is_file():
                raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
            text = report.read_text(encoding="utf-8", errors="replace")
        return parse_whatweb_json(text, guard)


def parse_whatweb_json(text: str, guard: EgressGuard) -> list[RawFinding]:
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    findings: list[RawFinding] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("target", "")).strip()
        if not target.startswith(("http://", "https://")):
            continue
        try:
            guard.check_url(target)
        except EgressDenied:
            continue
        plugins = entry.get("plugins", {})
        if not isinstance(plugins, dict):
            plugins = {}
        labels: list[str] = []
        for name, attrs in plugins.items():
            label = str(name)
            if isinstance(attrs, dict):
                versions = attrs.get("version")
                if isinstance(versions, list) and versions:
                    label += " " + ",".join(str(v) for v in versions[:3])
            labels.append(label)
        if not labels:
            continue
        evidence = ", ".join(labels)[:500]
        findings.append(
            RawFinding(
                title=f"Web technologies detected on {target}",
                category="web_technology",
                severity="info",
                confidence="high",
                affected_location=target,
                description=f"WhatWeb fingerprinted: {', '.join(labels)}.",
                standard_refs=["ISO27001-A.8.20"],
                evidence=evidence,
                raw={"target": target, "technologies": labels},
            )
        )
    return findings
