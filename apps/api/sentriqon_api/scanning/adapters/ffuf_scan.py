"""FFUF adapter (directory/path discovery only, bounded).

Uses one small bundled wordlist, never a credential/password list and
never a fuzz mode other than path discovery. Rate, threads, timeout and
the approved URL are fixed from the job; the run goes through the
scoped loopback proxy inside the sandbox.
"""

from __future__ import annotations

import json
from typing import Any

from sentriqon_api.scanning.adapters._discovery import (
    discovered_base,
    path_finding,
    require_wordlist,
)
from sentriqon_api.scanning.adapters._recon import in_scope, require_tool, run_report
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import binary_health

#: Max response statuses reported as discovered paths.
_MATCH_CODES = "200,204,301,302,307,401,403"


class FfufAdapter(ScannerAdapter):
    plugin_id = "ffuf"
    name = "FFUF"
    version = "2.1.0"
    asset_types = ("web",)
    capabilities = ("directory_discovery",)
    limitations = (
        "Runs only when ffuf is installed in the worker image.",
        "Uses -x (HTTP proxy URL) through ScopedProxy; verified against a live lab fixture.",
        "Directory/path discovery only, with a small bundled wordlist.",
        "No password/credential brute force and no recursion.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "ffuf not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("FFUF requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")
        require_wordlist()

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "rate_limit": job.max_requests_per_second,
            "threads": max(1, job.max_concurrency),
        }

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        base = discovered_base(job, guard, "FFUF")
        binary = require_tool(self.plugin_id, "ffuf is not installed in this worker image")
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-noninteractive",
            "-s",
            "-u",
            f"{base}FUZZ",
            "-w",
            str(require_wordlist()),
            "-o",
            output_path,
            "-of",
            "json",
            "-rate",
            str(spec["rate_limit"]),
            "-t",
            str(spec["threads"]),
            "-timeout",
            "10",
            "-mc",
            _MATCH_CODES,
        ]
        if proxy_url:
            argv.extend(["-x", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        base = discovered_base(job, guard, "FFUF")
        return run_report(
            self,
            job,
            guard,
            "ffuf.json",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_ffuf_json(text, base, guard),
            input_path=require_wordlist(),
        )


def parse_ffuf_json(text: str, base_url: str, guard: EgressGuard) -> list[RawFinding]:
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    results = data.get("results", []) if isinstance(data, dict) else []
    if not isinstance(results, list):
        return []
    findings: list[RawFinding] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        if not url:
            inp = entry.get("input")
            word = str(inp.get("FUZZ", "")).strip() if isinstance(inp, dict) else ""
            if word:
                url = base_url + word.lstrip("/")
        if not url.startswith(("http://", "https://")) or not in_scope(guard, url):
            continue
        findings.append(
            path_finding(
                url=url,
                status=entry.get("status"),
                detail_label="length",
                detail_value=entry.get("length"),
                tool_name="FFUF",
            )
        )
    return findings
