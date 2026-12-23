"""Shared helpers for the directory-discovery adapters (ffuf, gobuster)."""

from __future__ import annotations

from pathlib import Path

from sentriqon_api.scanning.contracts import JobSpec, RawFinding
from sentriqon_api.scanning.egress import EgressGuard

#: Bundled small directory wordlist; never a password list.
DISCOVERY_WORDLIST = Path(__file__).resolve().parent.parent / "rules" / "discovery-small.txt"


def require_wordlist() -> Path:
    """Return the bundled wordlist path, or refuse when it is missing."""
    if not DISCOVERY_WORDLIST.is_file():
        raise ValueError("bundled discovery wordlist is missing")
    return DISCOVERY_WORDLIST


def require_discovery_job(job: JobSpec, label: str) -> None:
    """Refuse a discovery job with no target, bad rate, or missing wordlist."""
    if not job.url_prefixes and not job.hosts:
        raise ValueError(f"{label} requires at least one in-scope URL or host")
    if job.max_requests_per_second < 1:
        raise ValueError("max_requests_per_second must be >= 1")
    require_wordlist()


def discovered_base(job: JobSpec, guard: EgressGuard, label: str) -> str:
    """First approved URL as a guarded base ending in ``/``."""
    require_discovery_job(job, label)
    base = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
    guard.check_url(base)
    return base.rstrip("/") + "/"


def path_finding(
    *,
    url: str,
    status: object,
    detail_label: str,
    detail_value: object,
    tool_name: str,
    redirect_target: str | None = None,
) -> RawFinding:
    """Build the shared RawFinding for a discovered directory/path."""
    evidence = f"GET {url} status={status} {detail_label}={detail_value}"
    raw: dict[str, object] = {"url": url, "status": status, detail_label: detail_value}
    if redirect_target is not None:
        evidence += f" redirect={redirect_target} (out of scope)"
        raw["out_of_scope_redirect"] = redirect_target
    return RawFinding(
        title=f"Discovered path {url} (status {status})",
        category="web_discovered_path",
        severity="info",
        confidence="high",
        affected_location=url,
        description=(
            f"{tool_name} found {url} with HTTP status {status} and {detail_label} {detail_value}."
        ),
        standard_refs=["ISO27001-A.8.20"],
        evidence=evidence[:500],
        raw=raw,
    )
