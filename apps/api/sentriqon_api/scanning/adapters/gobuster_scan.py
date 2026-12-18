"""Gobuster adapter (directory discovery only, bounded).

Runs the ``dir`` mode only with one small bundled wordlist; password,
vhost, DNS and fuzz modes are never used. Rate limit maps to a per-request
delay; the run goes through the scoped loopback proxy inside the sandbox.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.adapters.ffuf_scan import DISCOVERY_WORDLIST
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


def _base_target(job: JobSpec, guard: EgressGuard) -> str:
    if not job.url_prefixes and not job.hosts:
        raise ValueError("Gobuster requires at least one in-scope URL or host")
    base = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
    guard.check_url(base)
    return base.rstrip("/") + "/"


class GobusterAdapter(ScannerAdapter):
    plugin_id = "gobuster"
    name = "Gobuster"
    version = "3.6.0"
    asset_types = ("web",)
    capabilities = ("directory_discovery",)
    limitations = (
        "Runs only when gobuster is installed in the worker image.",
        "Directory discovery (dir mode) only with a small bundled wordlist.",
        "No password/credential brute force, vhost, DNS or fuzz modes.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "gobuster not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Gobuster requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")
        if not DISCOVERY_WORDLIST.is_file():
            raise ValueError("bundled discovery wordlist is missing")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        rps = max(1, job.max_requests_per_second)
        return {
            "delay_ms": max(1, 1000 // rps),
            "threads": max(1, job.max_concurrency),
            "timeout_seconds": job.max_duration_seconds,
        }

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        self.validate_config(job)
        base = _base_target(job, guard)
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "gobuster is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        argv = [
            binary,
            "dir",
            "--url",
            base,
            "--wordlist",
            str(DISCOVERY_WORDLIST),
            "--output",
            output_path,
            "--format",
            "json",
            "--threads",
            str(spec["threads"]),
            "--delay",
            f"{spec['delay_ms']}ms",
            "--timeout",
            "10s",
            "--no-error",
            "--no-color",
        ]
        if proxy_url:
            argv.extend(["--proxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        base = _base_target(job, guard)
        with tempfile.TemporaryDirectory(prefix="gobuster-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "gobuster.json")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, guard, report_path, proxy.url)
                result = run_sandboxed(
                    argv,
                    tool_path=Path(argv[0]),
                    work_dir=tmp_path,
                    input_path=DISCOVERY_WORDLIST,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            report = Path(report_path)
            if not report.is_file():
                raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
            text = report.read_text(encoding="utf-8", errors="replace")
        return parse_gobuster_output(text, base, guard)


def parse_gobuster_output(text: str, base_url: str, guard: EgressGuard) -> list[RawFinding]:
    entries: list[Any] = []
    stripped = text.strip()
    if not stripped:
        return []
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        if isinstance(data.get("results"), list):
            entries = data["results"]
        elif "path" in data or "Path" in data:
            entries = [data]
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    findings: list[RawFinding] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path", entry.get("Path", ""))).strip()
        if not path:
            continue
        url = path if path.startswith(("http://", "https://")) else base_url + path.lstrip("/")
        try:
            guard.check_url(url)
        except EgressDenied:
            continue
        status = entry.get("status", entry.get("Status"))
        size = entry.get("size", entry.get("Size"))
        findings.append(
            RawFinding(
                title=f"Discovered path {url} (status {status})",
                category="web_discovered_path",
                severity="info",
                confidence="high",
                affected_location=url,
                description=(f"Gobuster found {url} with HTTP status {status} and size {size}."),
                standard_refs=["ISO27001-A.8.20"],
                evidence=f"GET {url} status={status} size={size}"[:500],
                raw={"url": url, "status": status, "size": size},
            )
        )
    return findings
