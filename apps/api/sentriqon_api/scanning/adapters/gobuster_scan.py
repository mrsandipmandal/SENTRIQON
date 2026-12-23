"""Gobuster adapter (directory discovery only, bounded).

Runs the ``dir`` mode only with one small bundled wordlist; password,
vhost, DNS and fuzz modes are never used. Rate limit maps to a per-request
delay; the run goes through the scoped loopback proxy inside the sandbox.
"""

from __future__ import annotations

import re
from typing import Any

from sentriqon_api.scanning.adapters._discovery import (
    discovered_base,
    path_finding,
    require_discovery_job,
    require_wordlist,
)
from sentriqon_api.scanning.adapters._recon import (
    in_scope,
    load_json,
    out_of_scope_redirect,
    require_tool,
    run_report,
)
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import binary_health


class GobusterAdapter(ScannerAdapter):
    plugin_id = "gobuster"
    name = "Gobuster"
    version = "3.6"
    asset_types = ("web",)
    capabilities = ("directory_discovery",)
    limitations = (
        "Runs only when gobuster is installed in the worker image.",
        "Uses --proxy (HTTP URL) through ScopedProxy; verified against a live lab fixture.",
        "Proxy approves each CONNECT destination once; findings outside scope are dropped; "
        "reads only the documented [--> ...] redirect from text output and records an "
        "out-of-scope redirect target on the kept finding, not followed.",
        "Gobuster 3.6 dir has no --format flag; the adapter reads its text result lines "
        "(and still accepts JSON/JSONL reports).",
        "Directory discovery (dir mode) only with a small bundled wordlist.",
        "No password/credential brute force, vhost, DNS or fuzz modes.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "gobuster not found")

    def validate_config(self, job: JobSpec) -> None:
        require_discovery_job(job, "Gobuster")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        rps = max(1, job.max_requests_per_second)
        return {
            "delay_ms": max(1, 1000 // rps),
            "threads": max(1, job.max_concurrency),
        }

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        base = discovered_base(job, guard, "Gobuster")
        binary = require_tool(self.plugin_id, "gobuster is not installed in this worker image")
        spec = self.prepare_job(job)
        argv = [
            binary,
            "dir",
            "--url",
            base,
            "--wordlist",
            str(require_wordlist()),
            "--output",
            output_path,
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
        base = discovered_base(job, guard, "Gobuster")
        return run_report(
            self,
            job,
            guard,
            "gobuster.json",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_gobuster_output(text, base, guard),
            input_path=require_wordlist(),
        )


#: gobuster 3.6 dir output line, e.g. "admin (Status: 301) [Size: 0]".
_GOBUSTER_TEXT = re.compile(
    r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d+)\)"
    r"(?:\s+\[Size:\s*(?P<size>\d+)\])?"
    r"(?:\s+\[-->\s*(?P<redirect>\S+)\])?"
)

#: Terminal erase sequences can prefix result lines even with --no-color.
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def parse_gobuster_output(text: str, base_url: str, guard: EgressGuard) -> list[RawFinding]:
    stripped = text.strip()
    if not stripped:
        return []
    entries: list[Any] = []
    data = load_json(stripped)
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        if isinstance(data.get("results"), list):
            entries = data["results"]
        elif "path" in data or "Path" in data:
            entries = [data]
    else:
        for line in stripped.splitlines():
            line = _ANSI_ESCAPE.sub("", line).replace("\r", "").strip()
            if not line:
                continue
            match = _GOBUSTER_TEXT.match(line)
            if match:
                entries.append(
                    {
                        "path": match.group("path"),
                        "status": int(match.group("status")),
                        "size": int(match.group("size")) if match.group("size") else None,
                        "redirect": match.group("redirect"),
                    }
                )
                continue
            parsed = load_json(line)
            if isinstance(parsed, dict):
                entries.append(parsed)
    findings: list[RawFinding] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or entry.get("Path") or "").strip()
        if not path:
            continue
        url = path if path.startswith(("http://", "https://")) else base_url + path.lstrip("/")
        if not in_scope(guard, url):
            continue
        redirect = out_of_scope_redirect(guard, url, entry.get("redirect"))
        findings.append(
            path_finding(
                url=url,
                status=entry.get("status", entry.get("Status")),
                detail_label="size",
                detail_value=entry.get("size", entry.get("Size")),
                tool_name="Gobuster",
                redirect_target=redirect,
            )
        )
    return findings
