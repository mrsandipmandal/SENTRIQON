"""Nikto adapter (bounded web server misconfiguration scan).

Runs one approved URL through the scoped loopback proxy inside the
sandbox. Tuning is limited to informational checks (files, misconfig,
disclosure) and the run is capped by the job duration.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy
from sentriqon_api.scanning.sandbox import MAX_RUN_SECONDS, run_sandboxed
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)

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
        "Tuning is fixed to informational checks (123); no DoS checks.",
        "Scans only the approved URL; redirects outside scope are refused by the proxy.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "nikto not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Nikto requires at least one in-scope URL or host")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
        return {"target_url": target, "timeout_seconds": job.max_duration_seconds}

    def _targets(self, job: JobSpec, guard: EgressGuard) -> str:
        self.validate_config(job)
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
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "nikto is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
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
        with tempfile.TemporaryDirectory(prefix="nikto-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "nikto.json")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, guard, report_path, proxy.url)
                result = run_sandboxed(
                    argv,
                    tool_path=Path(argv[0]),
                    work_dir=tmp_path,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                    tool_dir=True,
                )
            if result.returncode not in {0, 1}:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            report = Path(report_path)
            if not report.is_file():
                raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
            text = report.read_text(encoding="utf-8", errors="replace")
        return parse_nikto_json(text, target, guard)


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
        msg = str(entry.get("msg", entry.get("message", ""))).strip()
        path = str(entry.get("url", entry.get("uri", "/"))).strip() or "/"
        location = path if path.startswith(("http://", "https://")) else _join(base_url, path)
        try:
            guard.check_url(location)
        except EgressDenied:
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
