"""FFUF adapter (directory/path discovery only, bounded).

Uses one small bundled wordlist, never a credential/password list and
never a fuzz mode other than path discovery. Rate, threads, timeout and
the approved URL are fixed from the job; the run goes through the
scoped loopback proxy inside the sandbox.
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

#: Bundled small directory wordlist; never a password list.
DISCOVERY_WORDLIST = Path(__file__).resolve().parent.parent / "rules" / "discovery-small.txt"
#: Max response statuses reported as discovered paths.
_MATCH_CODES = "200,204,301,302,307,401,403"


def _base_target(job: JobSpec, guard: EgressGuard) -> str:
    if not job.url_prefixes and not job.hosts:
        raise ValueError("FFUF requires at least one in-scope URL or host")
    base = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
    guard.check_url(base)
    return base.rstrip("/") + "/"


class FfufAdapter(ScannerAdapter):
    plugin_id = "ffuf"
    name = "FFUF"
    version = "2.1.0"
    asset_types = ("web",)
    capabilities = ("directory_discovery",)
    limitations = (
        "Runs only when ffuf is installed in the worker image.",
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
        if not DISCOVERY_WORDLIST.is_file():
            raise ValueError("bundled discovery wordlist is missing")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "rate_limit": job.max_requests_per_second,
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
            "ffuf is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-noninteractive",
            "-s",
            "-u",
            f"{base}FUZZ",
            "-w",
            str(DISCOVERY_WORDLIST),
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
        base = _base_target(job, guard)
        with tempfile.TemporaryDirectory(prefix="ffuf-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "ffuf.json")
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
        return parse_ffuf_json(text, base, guard)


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
        url = str(entry.get("url", "")).strip()
        if not url:
            word = ""
            inp = entry.get("input")
            if isinstance(inp, dict):
                word = str(inp.get("FUZZ", "")).strip()
            if word:
                url = base_url + word.lstrip("/")
        if not url.startswith(("http://", "https://")):
            continue
        try:
            guard.check_url(url)
        except EgressDenied:
            continue
        status = entry.get("status")
        length = entry.get("length")
        findings.append(
            RawFinding(
                title=f"Discovered path {url} (status {status})",
                category="web_discovered_path",
                severity="info",
                confidence="high",
                affected_location=url,
                description=(f"FFUF found {url} with HTTP status {status} and length {length}."),
                standard_refs=["ISO27001-A.8.20"],
                evidence=f"GET {url} status={status} length={length}"[:500],
                raw={"url": url, "status": status, "length": length},
            )
        )
    return findings
