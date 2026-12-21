"""WhatWeb adapter (bounded web technology fingerprinting).

Aggression level 1 (passive, light) against the approved URL only,
through the scoped loopback proxy inside the sandbox.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from sentriqon_api.scanning.adapters._recon import (
    in_scope,
    load_json,
    redirect_in_scope,
    redirect_value,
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


class WhatwebAdapter(ScannerAdapter):
    plugin_id = "whatweb"
    name = "WhatWeb"
    version = "0.5.5"
    asset_types = ("web",)
    capabilities = ("technology_fingerprint",)
    limitations = (
        "Runs only when whatweb is installed in the worker image.",
        "WhatWeb --proxy accepts host:port only (no scheme); the adapter strips http:// from "
        "ScopedProxy's URL. Passing a URL made WhatWeb connect to host 'http' on port 0.",
        "Automatic redirects are disabled (--follow-redirect=never); redirects inside a CONNECT "
        "tunnel are not re-checked by the proxy; findings outside scope are dropped from parsed "
        "output.",
        "Aggression level is fixed at 1 (passive).",
        "Fingerprints only the approved URL through the scoped proxy.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "whatweb not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("WhatWeb requires at least one in-scope URL or host")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "target_url": target_urls(job, "WhatWeb")[0],
            "threads": max(1, job.max_concurrency),
        }

    def _targets(self, job: JobSpec, guard: EgressGuard) -> str:
        target = str(self.prepare_job(job)["target_url"])
        guard.check_url(target)
        return target

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        target = self._targets(job, guard)
        binary = require_tool(self.plugin_id, "whatweb is not installed in this worker image")
        argv = [
            binary,
            "-a",
            "1",
            "--color=never",
            "--no-errors",
            "--max-threads",
            str(self.prepare_job(job)["threads"]),
            "--log-json",
            output_path,
            "--follow-redirect=never",
        ]
        if proxy_url:
            # WhatWeb --proxy takes host[:port], not a URL; passing
            # "http://host:port" makes it split on ':' and connect to host "http".
            parsed = urlsplit(proxy_url)
            if not parsed.hostname or not parsed.port:
                raise ValueError(f"WhatWeb proxy must be host:port, got {proxy_url!r}")
            argv.extend(["--proxy", f"{parsed.hostname}:{parsed.port}"])
        argv.append(target)
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        self._targets(job, guard)
        return run_report(
            self,
            job,
            guard,
            "whatweb.json",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_whatweb_json(text, guard),
            tool_dir=True,
        )


def parse_whatweb_json(text: str, guard: EgressGuard) -> list[RawFinding]:
    data = load_json(text)
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    findings: list[RawFinding] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("target") or "").strip()
        if not target.startswith(("http://", "https://")) or not in_scope(guard, target):
            continue
        if not redirect_in_scope(guard, target, redirect_value(entry)):
            continue
        plugins = entry.get("plugins", {})
        if not isinstance(plugins, dict):
            plugins = {}
        labels: list[str] = []
        for name, attrs in plugins.items():
            label = str(name)
            if isinstance(attrs, dict):
                versions = attrs.get("version")
                if isinstance(versions, list) and versions:
                    label += " " + ",".join(str(v) for v in versions[:3])
            labels.append(label)
        if not labels:
            continue
        evidence = ", ".join(labels)[:500]
        findings.append(
            RawFinding(
                title=f"Web technologies detected on {target}",
                category="web_technology",
                severity="info",
                confidence="high",
                affected_location=target,
                description=f"WhatWeb fingerprinted: {', '.join(labels)}.",
                standard_refs=["ISO27001-A.8.20"],
                evidence=evidence,
                raw={"target": target, "technologies": labels},
            )
        )
    return findings
