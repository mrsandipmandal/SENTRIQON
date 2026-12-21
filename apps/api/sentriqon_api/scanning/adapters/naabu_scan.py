"""ProjectDiscovery Naabu adapter (bounded connect port scan).

Connect scan only: no raw sockets. Every host and port is checked with
the egress guard (and the CIDR cap) before the argv is built, and the
run goes through the scoped loopback proxy inside the sandbox. Results
outside the approved scope are dropped.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from sentriqon_api.scanning.adapters._recon import require_tool, run_report
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.network import (
    MAX_NETWORK_ADDRESSES,
    NetworkValidationError,
    expand_network,
)
from sentriqon_api.scanning.toolchain import binary_health

_SEVERITY_BY_PORT = {
    23: "high",
    445: "high",
    3389: "high",
    6379: "high",
    2375: "critical",
    21: "high",
}


class NaabuAdapter(ScannerAdapter):
    plugin_id = "naabu"
    name = "ProjectDiscovery Naabu"
    version = "2.3.1"
    asset_types = ("network",)
    capabilities = ("port_scan",)
    limitations = (
        "Runs only when naabu is installed in the worker image.",
        "Connect scan only; no raw sockets, no SYN scan.",
        "naabu -proxy is SOCKS5-only, so the adapter passes proxy.socks_url (127.0.0.1:port), "
        "not the HTTP CONNECT listener; targets go on stdin because 2.3.1 ignores -host/-list.",
        "Never scans ports or hosts outside the approved scope.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "naabu not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts:
            raise ValueError("Naabu requires at least one in-scope host or CIDR")
        if not job.ports:
            raise ValueError("Naabu requires explicit in-scope ports")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")
        for port in job.ports:
            if not 1 <= int(port) <= 65535:
                raise ValueError(f"port out of range: {port}")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "ports": [int(p) for p in job.ports],
            "rate_limit": job.max_requests_per_second,
            "timeout_seconds": job.max_duration_seconds,
        }

    def _targets(self, job: JobSpec, guard: EgressGuard) -> list[str]:
        self.validate_config(job)
        ports = [int(p) for p in job.ports]
        targets: list[str] = []
        for host in job.hosts:
            if "/" in host:
                try:
                    network = ipaddress.ip_network(host, strict=True)
                except ValueError as exc:
                    raise ValueError(f"invalid CIDR in scope: {host}") from exc
                if network.num_addresses > MAX_NETWORK_ADDRESSES:
                    raise ValueError(
                        f"CIDR {network} exceeds the {MAX_NETWORK_ADDRESSES}-address cap"
                    )
                if network.prefixlen == 0:
                    raise ValueError("the whole address space is never a scan target")
                try:
                    expanded = expand_network(network)
                except NetworkValidationError as exc:
                    raise ValueError(exc.detail) from exc
                for address in expanded:
                    for port in ports:
                        guard.check_url(f"http://{address}:{port}/")
                    targets.append(address)
            else:
                host = host.strip().lower().rstrip(".")
                for port in ports:
                    guard.check_url(f"https://{host}:{port}/")
                targets.append(host)
        return list(dict.fromkeys(targets))

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        self._targets(job, guard)
        binary = require_tool(self.plugin_id, "naabu is not installed in this worker image")
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-silent",
            "-json",
            "-disable-update-check",
            "-scan-type",
            "connect",
            "-rate",
            str(spec["rate_limit"]),
            "-p",
            ",".join(str(int(p)) for p in spec["ports"]),
            "-o",
            output_path,
        ]
        if proxy_url:
            argv.extend(["-proxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # naabu 2.3.1 ignores -host/-list in this build and only scans
        # targets read from stdin (verified in the lab run). Targets still
        # pass the guard above; the stdin text comes only from job.hosts.
        targets = self._targets(job, guard)
        return run_report(
            self,
            job,
            guard,
            "naabu.jsonl",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_naabu_jsonl(text, guard),
            stdin_text="".join(f"{target}\n" for target in targets),
            use_socks=True,
        )


def parse_naabu_jsonl(text: str, guard: EgressGuard) -> list[RawFinding]:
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
        host = str(item.get("host") or item.get("ip") or "").strip()
        port = item.get("port")
        if not host or port is None:
            continue
        try:
            port_no = int(port)
        except (TypeError, ValueError):
            continue
        key = f"{host}:{port_no}"
        if key in seen:
            continue
        try:
            guard.check_url(f"https://{host}:{port_no}/")
        except EgressDenied:
            continue
        seen.add(key)
        findings.append(
            RawFinding(
                title=f"Open port {port_no} on {host}",
                category="network_open_port",
                severity=_SEVERITY_BY_PORT.get(port_no, "medium"),
                confidence="high",
                affected_location=f"network:{host}:{port_no}",
                description=(
                    f"Naabu reports port {port_no} open on {host}. "
                    "Confirm this service should be reachable from here."
                ),
                cwe_ids=["CWE-200"],
                standard_refs=["ISO27001-A.8.20"],
                evidence=f"{host}:{port_no} open"[:500],
                raw={"host": host, "port": port_no},
            )
        )
    return findings
