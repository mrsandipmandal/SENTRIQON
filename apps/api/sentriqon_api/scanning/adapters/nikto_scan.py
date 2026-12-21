"""Nikto adapter (bounded web server misconfiguration scan).

Runs one approved URL through the scoped loopback proxy inside the
sandbox. Tuning is limited to informational checks (files, misconfig,
disclosure) and the run is capped by the job duration.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from sentriqon_api.scanning.adapters._recon import (
    in_scope,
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
from sentriqon_api.scanning.sandbox import MAX_RUN_SECONDS
from sentriqon_api.scanning.toolchain import binary_health

#: Informational tuning only: interesting files, misconfiguration,
#: information disclosure. No denial-of-service tuning category.
_NIKTO_TUNING = "123"


class NiktoAdapter(ScannerAdapter):
    plugin_id = "nikto"
    name = "Nikto"
    version = "2.5.0"
    asset_types = ("web",)
    capabilities = ("web_server_scan", "misconfiguration_detection")
    limitations = (
        "Runs only when nikto is installed in the worker image.",
        "Uses -useproxy http://host:port through ScopedProxy (HTTP CONNECT/absolute-form).",
        "Nikto 2.5.0 JSON reporter calls JSON->new while loading only JSON::PP; the local install "
        "patches that line (see nikto INSTALL.txt) or -Format json fails with exit 255.",
        "Tuning is fixed to informational checks (123); no DoS checks.",
        "Scans only the approved URL; redirects outside scope are refused by the proxy.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "nikto not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Nikto requires at least one in-scope URL or host")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {"target_url": target_urls(job, "Nikto")[0]}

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
        binary = require_tool(self.plugin_id, "nikto is not installed in this worker image")
        maxtime = max(1, min(int(job.max_duration_seconds), MAX_RUN_SECONDS))
        argv = [
            binary,
            "-h",
            target,
            "-Format",
            "json",
            "-output",
            output_path,
            "-nointeractive",
            "-Tuning",
            _NIKTO_TUNING,
            "-maxtime",
            f"{maxtime}s",
        ]
        if proxy_url:
            argv.extend(["-useproxy", proxy_url])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        target = self._targets(job, guard)
        return run_report(
            self,
            job,
            guard,
            "nikto.json",
            lambda report_path, proxy_url: self.build_argv(
                job, guard, report_path, proxy_url=proxy_url
            ),
            lambda text: parse_nikto_json(text, target, guard),
            tool_dir=True,
            ok_codes=(0, 1),
        )


def parse_nikto_json(text: str, base_url: str, guard: EgressGuard) -> list[RawFinding]:
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        if isinstance(data.get("vulnerabilities"), list):
            items = data["vulnerabilities"]
        elif isinstance(data.get("nikto"), dict):
            nested = data["nikto"]
            if isinstance(nested.get("vulnerabilities"), list):
                items = nested["vulnerabilities"]
            elif isinstance(nested.get("items"), list):
                items = nested["items"]
    findings: list[RawFinding] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        msg = str(entry.get("msg") or entry.get("message") or "").strip()
        path = str(entry.get("url") or entry.get("uri") or "").strip()
        # Nikto 2.5.0 often leaves url empty and puts the path at the start
        # of msg, e.g. "/.git/HEAD: Git HEAD file found.".
        if not path:
            prefix, sep, rest = msg.partition(": ")
            if sep and prefix.startswith("/") and " " not in prefix:
                path = prefix
                msg = rest.strip() or msg
        if not path:
            path = "/"
        location = path if path.startswith(("http://", "https://")) else _join(base_url, path)
        if not in_scope(guard, location):
            continue
        ident = str(entry.get("id", entry.get("osvdb", ""))).strip()
        method = str(entry.get("method", "GET")).upper()
        evidence = f"{method} {location} {msg}".strip()[:500]
        findings.append(
            RawFinding(
                title=msg[:200] or f"Nikto finding {ident}",
                category="nikto_finding",
                severity="medium",
                confidence="medium",
                affected_location=location,
                description=msg or "Nikto reported a web server finding.",
                standard_refs=["ISO27001-A.8.9"],
                evidence=evidence,
                raw={"id": ident, "method": method},
            )
        )
    return findings


def _join(base_url: str, path: str) -> str:
    if path.startswith("/"):
        parts = urlsplit(base_url)
        return f"{parts.scheme}://{parts.netloc}{path}"
    return base_url.rstrip("/") + "/" + path
