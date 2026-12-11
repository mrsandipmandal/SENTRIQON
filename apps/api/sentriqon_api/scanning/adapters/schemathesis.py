"""Schemathesis adapter: schema-based property and negative testing (§5.2)."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import refuse_network_tool
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)

_FAILURE_KIND = {
    "failure": "server_error",
    "error": "server_error",
    "invalid": "contract_violation",
}


class SchemathesisAdapter(ScannerAdapter):
    plugin_id = "schemathesis"
    name = "Schemathesis"
    version = "3.39.0"
    asset_types = ("api", "web")
    capabilities = ("api_schema_testing", "bounded_active_scan")

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "schemathesis not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("Schemathesis requires an in-scope schema URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        base = job.url_prefixes[0].rstrip("/") if job.url_prefixes else f"https://{job.hosts[0]}"
        return {
            "schema_url": f"{base}/openapi.json",
            "checks": ["not_a_server_error", "status_code_conformance", "content_type_conformance"],
            "rate_limit": job.max_requests_per_second,
            "workers": job.max_concurrency,
        }

    def build_argv(self, job: JobSpec, report_path: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "schemathesis is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        return [
            binary,
            "run",
            str(spec["schema_url"]),
            "--checks",
            *[str(check) for check in spec["checks"]],
            "--workers",
            str(spec["workers"]),
            "--max-response-time",
            str(max(1, job.max_duration_seconds)),
            "--report",
            "junit",
            "--report-dir",
            report_path,
            "--hypothesis-derandomize",
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        guard.check_url(self.prepare_job(job)["schema_url"])
        refuse_network_tool(self.plugin_id)
        with tempfile.TemporaryDirectory(prefix="schemathesis-") as tmp:
            argv = self.build_argv(job, tmp)
            subprocess.run(  # noqa: S603
                argv,
                check=False,  # a failing assertion is a finding, not a crash
                shell=False,
                timeout=job.max_duration_seconds,
                capture_output=True,
            )
            report = Path(tmp) / "junit.xml"
            text = report.read_text(encoding="utf-8") if report.exists() else ""
        return parse_schemathesis_junit(text, base_url=str(self.prepare_job(job)["schema_url"]))


def parse_schemathesis_junit(text: str, *, base_url: str = "") -> list[RawFinding]:
    """Map Schemathesis JUnit failures to findings.

    Schemathesis writes one ``<testcase>`` per failing check with the endpoint in
    its ``name`` and the assertion in the ``<failure>`` body.
    """
    import xml.etree.ElementTree as ElementTree

    findings: list[RawFinding] = []
    if not text.strip():
        return findings
    try:
        # The report is tool output, but it is still untrusted input.
        root = ElementTree.fromstring(text)  # noqa: S314 - report, no external entities
    except ElementTree.ParseError:
        return findings

    for case in root.iter("testcase"):
        failure = case.find("failure")
        if failure is None:
            continue
        name = case.get("name", "schemathesis case")
        message = (failure.get("message") or failure.text or "").strip()
        lowered = message.lower()
        kind = (
            "server_error"
            if "500" in lowered
            else _FAILURE_KIND.get("invalid", "contract_violation")
        )
        findings.append(
            RawFinding(
                title=f"Schema-based test failure: {name}"[:300],
                category="api_schema",
                severity="medium" if kind == "contract_violation" else "low",
                confidence="high",
                affected_location=_location(name, base_url),
                description=(
                    "Schemathesis generated a request that violated the documented contract: "
                    f"{message[:800]}"
                ),
                cwe_ids=["CWE-20"] if kind == "contract_violation" else [],
                standard_refs=["OWASP-API-4:2023", "OWASP-ASVS-5.0:4.1.5"],
                evidence=json.dumps({"case": name, "failure": message[:2000]}),
                raw={"check": kind},
            )
        )
    return findings


_CASE_PATH = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)")


def _location(name: str, base_url: str) -> str:
    """Best-effort endpoint for a Schemathesis case name.

    Names look like ``GET /users [200]`` or ``test_users[GET /users]``; when no
    path can be recovered the schema URL is used, which stays in scope.
    """
    marker = "`"
    if marker in name:
        parts = name.split(marker)
        if len(parts) >= 3:
            return f"{base_url.rstrip('/')}{parts[1]}"
    match = _CASE_PATH.search(name)
    if match:
        path = match.group(2).split()[0].rstrip("]")
        return f"{base_url.rstrip('/')}{path}"
    return base_url or "openapi://schemathesis"
