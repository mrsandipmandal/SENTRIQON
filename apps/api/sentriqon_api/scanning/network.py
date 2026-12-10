"""Network scope and load-budget rules (spec §5.8, §5.12, §8.2, §8.5).

Pure logic, no I/O. A network target is only ever an explicit host, literal
IP, or CIDR from the approved scope, and a load test only ever runs inside an
explicit budget with ramp-up and automatic stop conditions. Nothing here
opens a connection; adapters and the egress guard enforce these rules before
any tool is built.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass

MAX_NETWORK_ADDRESSES = 4096
_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

#: Ports whose exposure is worth a finding on declared scope alone (§5.8).
RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP serves credentials and data in cleartext", "high"),
    23: ("Telnet is a cleartext administration protocol", "high"),
    69: ("TFTP has no authentication", "medium"),
    111: ("RPCbind exposes RPC services to enumeration", "medium"),
    135: ("RPC endpoint mapper aids lateral movement", "medium"),
    139: ("NetBIOS session service is a legacy exposure", "medium"),
    445: ("SMB exposed beyond a trusted LAN enables worm-style spread", "high"),
    2049: ("NFS shares may expose files without strong authentication", "medium"),
    2375: ("Unauthenticated Docker API gives full host control", "critical"),
    2379: ("etcd without client certificates exposes cluster state", "high"),
    3306: ("Database port reachable from the network widens brute-force surface", "medium"),
    3389: ("RDP exposed to the network is a common extortion entry point", "high"),
    5432: ("Database port reachable from the network widens brute-force surface", "medium"),
    5900: ("VNC may expose a desktop console", "medium"),
    6379: ("Redis typically has no authentication by default", "high"),
    6443: ("Kubernetes API exposure invites credential attacks", "medium"),
    9200: ("Elasticsearch HTTP API exposure has a breach history", "medium"),
}


class NetworkValidationError(ValueError):
    """A network target or budget is unsafe or too broad to accept."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _check_blocked(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
    if (
        network.is_multicast
        or network.is_reserved
        or network.is_unspecified
        or network.is_link_local
    ):
        raise NetworkValidationError(
            "blocked_network", f"{network} is a multicast, reserved or link-local range"
        )
    for meta in _METADATA_NETWORKS:
        if meta.version == network.version and network.overlaps(meta):
            raise NetworkValidationError(
                "blocked_network", f"{network} contains a cloud metadata address"
            )


def parse_cidr(
    text: str, *, allow_private: bool = False
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse one strict CIDR under the Phase 6 caps. Raises NetworkValidationError."""
    try:
        network = ipaddress.ip_network(text.strip(), strict=True)
    except ValueError as exc:
        raise NetworkValidationError(
            "invalid_cidr", f"{text!r} is not a strict CIDR network"
        ) from exc
    if network.prefixlen == 0:
        raise NetworkValidationError("broad_network", f"{network} is the whole address space")
    if network.num_addresses > MAX_NETWORK_ADDRESSES:
        raise NetworkValidationError(
            "broad_network",
            f"{network} has {network.num_addresses} addresses; the cap is {MAX_NETWORK_ADDRESSES}",
        )
    _check_blocked(network)
    if network.is_private and not allow_private:
        raise NetworkValidationError(
            "private_network",
            f"{network} is private; private ranges need a lab scope with allow_private",
        )
    return network


def check_literal_ip(
    text: str, *, allow_private: bool = False
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate a single literal IP host the same way. Raises NetworkValidationError."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError as exc:
        raise NetworkValidationError("invalid_ip", f"{text!r} is not an IP address") from exc
    _check_blocked(ipaddress.ip_network(ip))
    if ip.is_private and not allow_private:
        raise NetworkValidationError(
            "private_network",
            f"{ip} is private; private ranges need a lab scope with allow_private",
        )
    return ip


def expand_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> list[str]:
    """Bounded host expansion; never materialises more than the cap."""
    if network.num_addresses > MAX_NETWORK_ADDRESSES:
        raise NetworkValidationError("broad_network", f"{network} exceeds the host cap")
    if isinstance(network, ipaddress.IPv4Network):
        return [str(host) for host in network.hosts()] or [str(network.network_address)]
    return [str(network.network_address)]


def is_excluded(target: str, exclusions: tuple[str, ...] | list[str]) -> bool:
    """True when an explicit exclusion names this host or overlaps this CIDR."""
    for raw in exclusions:
        item = raw.strip()
        if not item:
            continue
        if item.lower() == target.lower():
            return True
        try:
            excl_net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        try:
            target_net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            continue
        if excl_net.version == target_net.version and target_net.overlaps(excl_net):
            return True
    return False


@dataclass(frozen=True)
class LoadBudget:
    """Hard limits for a controlled load run (§5.12). Zero means not set."""

    max_requests_per_second: int
    max_concurrency: int
    max_duration_seconds: int
    max_total_requests: int
    max_data_transfer_bytes: int


def budget_problems(budget: LoadBudget) -> list[str]:
    """Stable problem codes; empty means the budget is complete and coherent."""
    problems: list[str] = []
    if budget.max_requests_per_second < 1:
        problems.append("request_rate_missing")
    if budget.max_concurrency < 1:
        problems.append("concurrency_missing")
    if budget.max_duration_seconds < 1:
        problems.append("duration_missing")
    if budget.max_total_requests < 1:
        problems.append("total_requests_missing")
    if budget.max_data_transfer_bytes < 1:
        problems.append("data_budget_missing")
    if budget.max_total_requests > 0 and budget.max_concurrency > budget.max_total_requests:
        problems.append("concurrency_exceeds_total_requests")
    return problems


@dataclass(frozen=True)
class RampStage:
    index: int
    duration_seconds: int
    target_requests_per_second: int
    concurrency: int
    planned_requests: int


def plan_load(budget: LoadBudget) -> tuple[RampStage, ...]:
    """Gradual ramp-up inside the budget; planned requests never exceed it."""
    problems = budget_problems(budget)
    if problems:
        raise NetworkValidationError(
            "invalid_budget", "load budget is incomplete: " + ", ".join(problems)
        )
    total_duration = budget.max_duration_seconds
    fractions = ((1 / 3, 0.5), (1 / 3, 0.75), (1 / 3, 1.0))
    stages: list[RampStage] = []
    remaining_requests = budget.max_total_requests
    remaining_duration = total_duration
    for index, (share, rate_share) in enumerate(fractions):
        if index == len(fractions) - 1:
            duration = remaining_duration
        else:
            duration = max(1, round(total_duration * share))
            duration = min(duration, remaining_duration)
        remaining_duration -= duration
        rate = max(1, round(budget.max_requests_per_second * rate_share))
        planned = min(rate * duration, remaining_requests)
        if planned <= 0:
            break
        rate = max(1, planned // max(1, duration)) if duration else rate
        planned = min(rate * duration, remaining_requests)
        concurrency = max(1, math.ceil(budget.max_concurrency * rate_share))
        concurrency = min(concurrency, budget.max_concurrency, planned)
        stages.append(
            RampStage(
                index=index + 1,
                duration_seconds=duration,
                target_requests_per_second=rate,
                concurrency=concurrency,
                planned_requests=planned,
            )
        )
        remaining_requests -= planned
        if remaining_requests <= 0:
            break
    return tuple(stages)


@dataclass(frozen=True)
class StopThresholds:
    max_error_rate: float = 0.25
    max_server_error_rate: float = 0.1
    max_p95_latency_ms: int = 0  # 0 disables the latency stop
    min_samples_for_rate_stop: int = 20


@dataclass(frozen=True)
class SampleWindow:
    elapsed_seconds: float
    requests_sent: int
    data_sent_bytes: int
    error_count: int
    server_error_count: int
    total_count: int
    p95_latency_ms: float


def evaluate_stop(
    window: SampleWindow, budget: LoadBudget, thresholds: StopThresholds | None = None
) -> str | None:
    """Automatic stop conditions (§8.5). Returns a reason code, or None to continue."""
    limits = thresholds or StopThresholds()
    if window.elapsed_seconds >= budget.max_duration_seconds > 0:
        return "duration_budget_exceeded"
    if budget.max_total_requests > 0 and window.requests_sent >= budget.max_total_requests:
        return "request_budget_exceeded"
    if (
        budget.max_data_transfer_bytes > 0
        and window.data_sent_bytes >= budget.max_data_transfer_bytes
    ):
        return "data_budget_exceeded"
    if window.total_count >= limits.min_samples_for_rate_stop and window.total_count > 0:
        if window.error_count / window.total_count > limits.max_error_rate:
            return "error_rate_exceeded"
        if window.server_error_count / window.total_count > limits.max_server_error_rate:
            return "server_error_rate_exceeded"
    if limits.max_p95_latency_ms > 0 and window.p95_latency_ms > limits.max_p95_latency_ms:
        return "latency_threshold_exceeded"
    return None
