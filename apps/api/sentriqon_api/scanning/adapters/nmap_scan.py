"""Nmap adapter (spec §5.8).

Builds a fixed argv list and parses Nmap XML. The adapter is unavailable
unless an `nmap` binary is installed in the worker image. Every host and
port is re-checked against the egress guard and the CIDR caps before the
argv is built: the scope never expands implicitly, and a CIDR wider than
the cap is refused instead of scanned.
"""

from __future__ import annotations

import ipaddress
import subprocess
import tempfile
import xml.etree.ElementTree as ET  # noqa: S314 - nmap output is trusted worker output
from pathlib import Path
from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.network import (
    MAX_NETWORK_ADDRESSES,
    NetworkValidationError,
    expand_network,
)
from sentriqon_api.scanning.sandbox import refuse_network_tool
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)

_SEVERITY_BY_PORT = {
    23: "high",
    445: "high",
    3389: "high",
    6379: "high",
    2375: "critical",
    21: "high",
}


class NmapAdapter(ScannerAdapter):
    plugin_id = "nmap"
    name = "Nmap"
    version = "7.95"
    asset_types = ("network",)
    capabilities = ("port_scan", "service_version")
    limitations = (
        "Runs only when nmap is installed in the worker image.",
        "Never expands beyond the approved hosts, CIDRs and ports.",
        "No vulnerability scripts (NSE vuln) run in this phase.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "nmap not found")

    def _targets(self, job: JobSpec, guard: EgressGuard) -> list[str]:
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
                    guard.check_url(f"http://{address}/")
                    targets.append(address)
            else:
                # Hostnames pass the full guard (allowlist, port, DNS, blocked IP).
                guard.check_url(f"https://{host}/")
                targets.append(host)
        return targets

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts:
            raise ValueError("Nmap requires at least one in-scope host or CIDR")
        if not job.ports:
            raise ValueError("Nmap requires explicit in-scope ports")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "hosts": list(job.hosts),
            "ports": list(job.ports),
            "profile": job.profile,
        }

    def build_argv(self, job: JobSpec, guard: EgressGuard, report_path: str) -> list[str]:
        # Target validation runs before the binary check so a bad scope is
        # refused the same way whether nmap is installed or not.
        targets = self._targets(job, guard)
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "Nmap is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        ports = ",".join(str(int(p)) for p in job.ports)
        return [
            binary,
            "-Pn",
            "-sV",
            "--version-intensity",
            "0",
            "-p",
            ports,
            "-oX",
            report_path,
            "--",
            *targets,
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Scope check first: build_argv re-checks every target with the guard.
        self.build_argv(job, guard, "/dev/null")
        refuse_network_tool(self.plugin_id)
        with tempfile.TemporaryDirectory(prefix="nmap-") as tmp:
            report_path = str(Path(tmp) / "nmap.xml")
            argv = self.build_argv(job, guard, report_path)
            # argv is a fixed, reviewed list; no shell, no user-controlled flags.
            subprocess.run(  # noqa: S603
                argv,
                check=True,
                shell=False,
                timeout=job.max_duration_seconds,
                capture_output=True,
            )
            data = Path(report_path).read_text(encoding="utf-8")
        return parse_nmap_xml(data)

    def cancel(self) -> None:
        return None


def parse_nmap_xml(data: bytes | str) -> list[RawFinding]:
    """Parse Nmap XML. Untrusted text: DTD is refused before parsing."""
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("nmap output declares a DTD; refused as untrusted input")
    try:
        root = ET.fromstring(text)  # noqa: S314 - DTD refused above
    except ET.ParseError as exc:
        raise ValueError(f"nmap output is not valid XML: {exc}") from exc

    findings: list[RawFinding] = []
    for host_el in root.iter("host"):
        addresses = [
            str(el.attrib.get("addr", ""))
            for el in host_el.iter("address")
            if el.attrib.get("addrtype") in {"ipv4", "ipv6"}
        ]
        location_host = addresses[0] if addresses else "unknown-host"
        for port_el in host_el.iter("port"):
            portid = port_el.attrib.get("portid", "")
            state_el = port_el.find("state")
            state = state_el.attrib.get("state", "") if state_el is not None else ""
            service_el = port_el.find("service")
            service = service_el.attrib.get("name", "") if service_el is not None else ""
            product = service_el.attrib.get("product", "") if service_el is not None else ""
            version = service_el.attrib.get("version", "") if service_el is not None else ""
            location = f"network:{location_host}:{portid}" if portid else f"network:{location_host}"
            if state == "open":
                try:
                    port_no = int(portid)
                except ValueError:
                    port_no = 0
                severity = _SEVERITY_BY_PORT.get(port_no, "medium")
                findings.append(
                    RawFinding(
                        title=f"Open port {portid} ({service or 'unknown service'})",
                        category="network_open_port",
                        severity=severity,
                        confidence="high",
                        affected_location=location,
                        description=(
                            f"Nmap reports port {portid} open"
                            + (
                                f" running {product} {version}".strip()
                                if product or version
                                else ""
                            )
                            + ". Confirm this service should be reachable from here."
                        ),
                        cwe_ids=["CWE-200"],
                        standard_refs=["ISO27001-A.8.20"],
                        evidence=(
                            f"{location_host}:{portid} {state}"
                            f" {service} {product} {version}".strip()
                        ),
                        raw={"port": portid, "service": service},
                    )
                )
            elif state == "filtered":
                findings.append(
                    RawFinding(
                        title=f"Filtered port {portid}",
                        category="network_filtered_port",
                        severity="info",
                        confidence="medium",
                        affected_location=location,
                        description=(
                            "Nmap reports this port filtered (no reply or ICMP unreachable)."
                        ),
                        cwe_ids=[],
                        standard_refs=["ISO27001-A.8.20"],
                        evidence=f"{location_host}:{portid} filtered",
                        raw={"port": portid},
                    )
                )
    return findings
