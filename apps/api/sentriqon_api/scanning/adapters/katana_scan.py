"""ProjectDiscovery Katana adapter (bounded web crawl).

Crawls only approved URLs at a fixed shallow depth, honouring the job
rate limit and concurrency, through the scoped loopback proxy inside
the sandbox. Discovered endpoints outside the approved scope are
dropped: scope never expands implicitly.
"""

from __future__ import annotations

from typing import Any

from sentriqon_api.scanning.adapters._recon import (
    checked_urls,
    in_scope,
    iter_json_lines,
    out_of_scope_redirect,
    require_tool,
    run_report,
    target_urls,
)
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import binary_health

#: Fixed shallow crawl depth (lab slice bound).
_CRAWL_DEPTH = 2


class KatanaAdapter(ScannerAdapter):
    plugin_id = "katana"
    name = "ProjectDiscovery Katana"
    version = "1.1.0"
    asset_types = ("web",)
    capabilities = ("web_crawl", "endpoint_discovery")
    limitations = (
        "Runs only when katana is installed in the worker image.",
        "Uses -proxy (HTTP proxy URL) through ScopedProxy (HTTP CONNECT for HTTPS, "
        "absolute-form for HTTP); verified against a live lab fixture.",
        "Automatic redirects are disabled (-dr); redirects followed inside a CONNECT tunnel "
        "are not re-checked by the proxy; findings outside scope are dropped from parsed output; "
        "reads only the documented response.headers.location field and records an "
        "out-of-scope redirect target on the kept finding, not followed.",
        "Crawl depth is fixed at 2; no headless browser mode.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "katana not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Katana requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "targets": target_urls(job, "Katana"),
            "rate_limit": job.max_requests_per_second,
            "concurrency": max(1, job.max_concurrency),
        }

    def _targets(self, job: JobSpec, guard: EgressGuard) -> list[str]:
        return checked_urls(job, guard, "Katana")

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        targets = self._targets(job, guard)
        binary = require_tool(self.plugin_id, "katana is not installed in this worker image")
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-silent",
            "-jsonl",
            "-no-color",
            "-disable-update-check",
            "-dr",
            "-d",
            str(_CRAWL_DEPTH),
            "-rate-limit",
            str(spec["rate_limit"]),
            "-concurrency",
            str(spec["concurrency"]),
            "-o",
            output_path,
        ]
        for url in targets:
            argv.extend(["-u", url])
        if proxy_url:
            argv.extend(["-proxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        self._targets(job, guard)
        return run_report(
            self,
            job,
            guard,
            "katana.jsonl",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_katana_jsonl(text, guard),
        )


def parse_katana_jsonl(text: str, guard: EgressGuard) -> list[RawFinding]:
    findings: list[RawFinding] = []
    seen: set[str] = set()
    for item in iter_json_lines(text):
        request = item.get("request") or {}
        response = item.get("response") or {}
        if not isinstance(request, dict) or not isinstance(response, dict):
            continue
        endpoint = str(request.get("endpoint") or "").strip()
        if not endpoint.startswith(("http://", "https://")) or not in_scope(guard, endpoint):
            continue
        if endpoint in seen:
            continue
        seen.add(endpoint)
        raw_headers = response.get("headers")
        headers = raw_headers if isinstance(raw_headers, dict) else {}
        # HTTP header names are case-insensitive; match only the documented
        # Location header.
        location = next(
            (value for key, value in headers.items() if str(key).lower() == "location"),
            None,
        )
        redirect = out_of_scope_redirect(guard, endpoint, location)
        method = str(request.get("method") or "GET").upper()
        status = response.get("status_code")
        tech_raw = response.get("technologies") or []
        tech = [str(t) for t in tech_raw] if isinstance(tech_raw, list) else []
        detail = " ".join(
            part
            for part in (
                method,
                f"status={status}" if status is not None else "",
                f"tech={','.join(tech)}" if tech else "",
                f"redirect={redirect} (out of scope)" if redirect else "",
            )
            if part
        )
        raw: dict[str, object] = {
            "endpoint": endpoint,
            "method": method,
            "status": status,
        }
        if redirect is not None:
            raw["out_of_scope_redirect"] = redirect
        findings.append(
            RawFinding(
                title=f"Discovered endpoint {endpoint}",
                category="recon_endpoint",
                severity="info",
                confidence="high",
                affected_location=endpoint,
                description=f"Katana crawled {endpoint} ({detail or method}).",
                standard_refs=["ISO27001-A.8.20"],
                evidence=detail[:500] or endpoint,
                raw=raw,
            )
        )
    return findings
