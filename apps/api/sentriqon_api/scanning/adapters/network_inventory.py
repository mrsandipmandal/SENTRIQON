"""Network inventory adapter: declared-scope plan, no probing (spec §5.8).

Static and bounded. It reads only the approved scope hosts, CIDRs and ports,
validates every network with `scanning.network`, and reports risky declared
ports and over-broad CIDRs as findings. It opens no connection. A live Nmap
run is a separate adapter that needs the binary installed and an explicit
safe-profile scope; it is not part of this phase.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.network import (
    RISKY_PORTS,
    NetworkValidationError,
    check_literal_ip,
    is_excluded,
    parse_cidr,
)

_LOOPBACK_HINT = ("localhost", "127.", "::1")


def _is_literal_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _allow_private(job: JobSpec) -> bool:
    """Private ranges only when the scope opted in (job carries the flag)."""
    return bool(job.allow_private) and job.environment in {"lab", "local"}


class NetworkInventoryAdapter(ScannerAdapter):
    plugin_id = "network-inventory"
    name = "Sentriqon network scope inventory"
    version = "1.0.0"
    asset_types = ("network",)
    capabilities = (
        "declared_host_inventory",
        "declared_cidr_validation",
        "declared_port_exposure",
    )
    limitations = (
        "Static only: no port was probed and no service banner was read.",
        "Findings describe declared scope, not observed reachability.",
        "No Nmap or Greenbone run happened in this phase.",
        "DNS records and TLS configuration are reported by other adapters.",
    )

    def health(self) -> AdapterHealth:
        return AdapterHealth(self.plugin_id, True, self.version, "in-process static checker")

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts and not job.ports:
            raise ValueError("network-inventory requires at least one in-scope host or port")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "hosts": list(job.hosts),
            "ports": list(job.ports),
            "profile": job.profile,
            "environment": job.environment,
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard  # no network access at all
        allow_private = _allow_private(job)
        findings: list[RawFinding] = []

        for host in job.hosts:
            location = f"network:{host}"
            if host.lower().rstrip(".") in {"localhost"} or host.startswith(_LOOPBACK_HINT):
                findings.append(
                    RawFinding(
                        title="Loopback host declared in network scope",
                        category="network_loopback_scope",
                        severity="medium",
                        confidence="high",
                        affected_location=location,
                        description=(
                            "Loopback is reachable only through an enrolled Local "
                            "Agent with explicit local scope (§8.3); a cloud worker "
                            "must not treat it as an ordinary target."
                        ),
                        cwe_ids=["CWE-693"],
                        standard_refs=["ISO27001-A.8.20"],
                        evidence=host,
                    )
                )
                continue
            if "/" in host:
                try:
                    network = parse_cidr(host, allow_private=allow_private)
                except NetworkValidationError as exc:
                    findings.append(
                        RawFinding(
                            title="Declared CIDR is unsafe or over-broad",
                            category="network_cidr_invalid",
                            severity="medium",
                            confidence="high",
                            affected_location=location,
                            description=f"{exc.code}: {exc.detail}",
                            cwe_ids=["CWE-693"],
                            standard_refs=["ISO27001-A.8.20"],
                            evidence=host,
                        )
                    )
                    continue
                if is_excluded(host, job.exclusions):
                    continue
                findings.append(
                    RawFinding(
                        title="CIDR declared in network scope",
                        category="network_cidr_inventory",
                        severity="info",
                        confidence="high",
                        affected_location=location,
                        description=(
                            f"{network} spans {network.num_addresses} addresses inside "
                            "the approved cap. Each address still needs its own "
                            "egress check before any connection."
                        ),
                        cwe_ids=[],
                        standard_refs=["ISO27001-A.8.20"],
                        evidence=str(network),
                    )
                )
            elif _is_literal_ip(host):
                try:
                    check_literal_ip(host, allow_private=allow_private)
                except NetworkValidationError as exc:
                    findings.append(
                        RawFinding(
                            title="Declared IP host is unsafe",
                            category="network_ip_invalid",
                            severity="medium",
                            confidence="high",
                            affected_location=location,
                            description=f"{exc.code}: {exc.detail}",
                            cwe_ids=["CWE-693"],
                            standard_refs=["ISO27001-A.8.20"],
                            evidence=host,
                        )
                    )

        risky = {port: RISKY_PORTS[port] for port in job.ports if port in RISKY_PORTS}
        if risky:
            listing = ", ".join(
                f"{port} ({detail})" for port, (detail, _sev) in sorted(risky.items())
            )
            max_sev = "critical" if any(sev == "critical" for _d, sev in risky.values()) else "high"
            findings.append(
                RawFinding(
                    title="Risky management or data ports declared in scope",
                    category="network_port_exposure",
                    severity=max_sev,
                    confidence="high",
                    affected_location="network:declared-ports",
                    description=(
                        "These ports are commonly abused when reachable from "
                        f"untrusted networks: {listing}. Static review only; no "
                        "port was probed to confirm reachability."
                    ),
                    cwe_ids=["CWE-200"],
                    standard_refs=["ISO27001-A.8.20"],
                    evidence="\n".join(str(port) for port in sorted(risky)),
                )
            )

        findings.append(
            RawFinding(
                title="Network scope inventoried statically",
                category="network_inventory",
                severity="info",
                confidence="high",
                affected_location="network:scope",
                description=(
                    f"Checked {len(job.hosts)} declared host(s) and {len(job.ports)} "
                    "declared port(s) against the Phase 6 scope rules. No connection "
                    "was made."
                ),
                cwe_ids=[],
                standard_refs=["ISO27001-A.8.20"],
                evidence=f"hosts={len(job.hosts)} ports={len(job.ports)}",
            )
        )
        return findings
