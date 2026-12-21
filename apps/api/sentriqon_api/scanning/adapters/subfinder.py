"""ProjectDiscovery Subfinder adapter (bounded passive subdomain enum).

Runs under the same scoped sandbox as the other network tools: the tool
reaches passive sources only through the loopback proxy, which refuses
every destination outside the approved scope. Discovered names that are
not already in the approved scope are dropped: scope never expands
implicitly (spec §8.2).
"""

from __future__ import annotations

import json
from typing import Any

from sentriqon_api.scanning.adapters._recon import in_scope, require_tool, run_report
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import binary_health


def _in_scope(guard: EgressGuard, host: str) -> bool:
    if not host or "/" in host or " " in host:
        return False
    return in_scope(guard, f"https://{host}/")


class SubfinderAdapter(ScannerAdapter):
    plugin_id = "subfinder"
    name = "ProjectDiscovery Subfinder"
    version = "2.6.6"
    asset_types = ("web",)
    capabilities = ("subdomain_enumeration",)
    limitations = (
        "Runs only when subfinder is installed in the worker image.",
        "Uses -proxy (HTTP proxy URL). Passive sources are external hosts not in scope, so "
        "ScopedProxy refuses their CONNECT requests; subfinder usually returns 0 findings.",
        "Retries against refused sources can consume the scan timeout; no passive source is "
        "reachable without a new scope/ADR decision.",
        "Only hostnames already in the approved scope are reported; new names never expand scope.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "subfinder not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts:
            raise ValueError("Subfinder requires at least one in-scope domain or host")
        for host in job.hosts:
            if "/" in host:
                raise ValueError("Subfinder accepts hostnames, not CIDR ranges")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {"hosts": list(job.hosts)}

    def _targets(self, job: JobSpec, guard: EgressGuard) -> list[str]:
        self.validate_config(job)
        targets = list(dict.fromkeys(host.strip().lower().rstrip(".") for host in job.hosts))
        for host in targets:
            guard.check_url(f"https://{host}/")
        return targets

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        targets = self._targets(job, guard)
        binary = require_tool(self.plugin_id, "subfinder is not installed in this worker image")
        argv = [binary, "-silent", "-json", "-disable-update-check", "-o", output_path]
        for host in targets:
            argv.extend(["-d", host])
        if proxy_url:
            argv.extend(["-proxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Scope is checked before any run; the parse step re-checks output.
        self._targets(job, guard)
        return run_report(
            self,
            job,
            guard,
            "subfinder.jsonl",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_subfinder_jsonl(text, guard),
        )


def parse_subfinder_jsonl(text: str, guard: EgressGuard) -> list[RawFinding]:
    findings: list[RawFinding] = []
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip().lower().rstrip(".")
        if not host or host in seen or not _in_scope(guard, host):
            continue
        seen.add(host)
        source = str(item.get("source") or "")
        findings.append(
            RawFinding(
                title=f"In-scope host {host} found by passive enumeration",
                category="recon_subdomain",
                severity="info",
                confidence="medium",
                affected_location=f"https://{host}/",
                description=f"Subfinder lists {host} from passive source {source or 'unknown'}.",
                standard_refs=["ISO27001-A.8.20"],
                evidence=f"{host} source={source}"[:500],
                raw={"host": host, "source": source},
            )
        )
    return findings
