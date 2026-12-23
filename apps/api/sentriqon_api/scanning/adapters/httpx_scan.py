"""ProjectDiscovery httpx adapter (bounded live-host and tech probing).

Only approved URLs/hosts are probed. Every target passes the egress
guard before the argv is built, and the tool reaches them through the
scoped loopback proxy inside the sandbox. Results outside the scope are
dropped, never reported.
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


class HttpxAdapter(ScannerAdapter):
    plugin_id = "httpx"
    name = "ProjectDiscovery httpx"
    version = "1.6.9"
    asset_types = ("web", "api")
    capabilities = ("web_probe", "technology_detection")
    limitations = (
        "Runs only when the ProjectDiscovery httpx binary is installed in the worker image.",
        "Uses -proxy (HTTP proxy URL); HTTPS targets use HTTP CONNECT and plain HTTP uses "
        "absolute-form through ScopedProxy.",
        "Redirects followed inside a CONNECT tunnel are not re-checked by the proxy.",
        "Probes only approved URLs/hosts; findings outside scope are dropped from parsed output; "
        "reads only the documented location field and records an out-of-scope redirect target "
        "on the kept finding, not followed.",
        "Passive/no-probe mode; no directory fuzzing or brute force.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "httpx not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("httpx requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "targets": target_urls(job, "httpx"),
            "rate_limit": job.max_requests_per_second,
            "threads": max(1, job.max_concurrency),
        }

    def _targets(self, job: JobSpec, guard: EgressGuard) -> list[str]:
        return checked_urls(job, guard, "httpx")

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        targets = self._targets(job, guard)
        binary = require_tool(self.plugin_id, "httpx is not installed in this worker image")
        spec = self.prepare_job(job)
        argv = [
            binary,
            "-silent",
            "-json",
            "-no-color",
            "-disable-update-check",
            "-o",
            output_path,
            "-rate-limit",
            str(spec["rate_limit"]),
            "-threads",
            str(spec["threads"]),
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
            "httpx.jsonl",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_httpx_jsonl(text, guard),
        )


def parse_httpx_jsonl(text: str, guard: EgressGuard) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for item in iter_json_lines(text):
        url = str(item.get("url") or item.get("input") or "").strip()
        if not url.startswith(("http://", "https://")) or not in_scope(guard, url):
            continue
        redirect = out_of_scope_redirect(guard, url, item.get("location"))
        status = item.get("status_code")
        title = str(item.get("title") or "")
        tech_raw = item.get("tech") or []
        if isinstance(tech_raw, str):
            tech = [tech_raw]
        elif isinstance(tech_raw, list):
            tech = [str(t) for t in tech_raw if str(t).strip()]
        else:
            tech = []
        server = str(item.get("webserver") or "")
        detail = " ".join(
            part
            for part in (
                f"status={status}" if status is not None else "",
                f"title={title!r}" if title else "",
                f"tech={','.join(tech)}" if tech else "",
                f"server={server}" if server else "",
                f"redirect={redirect} (out of scope)" if redirect else "",
            )
            if part
        )
        raw: dict[str, object] = {"url": url, "status": status, "tech": tech}
        if redirect is not None:
            raw["out_of_scope_redirect"] = redirect
        findings.append(
            RawFinding(
                title=f"Live web endpoint: {url}",
                category="recon_live_host",
                severity="info",
                confidence="high",
                affected_location=url,
                description=(f"httpx reached {url}" + (f" ({detail})." if detail else ".")),
                standard_refs=["ISO27001-A.8.20"],
                evidence=detail[:500] or url,
                raw=raw,
            )
        )
    return findings
