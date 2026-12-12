"""Schemathesis adapter: schema-based property and negative testing (§5.2).

Runs inside the ADR-0020 scoped sandbox; every request goes through
the host egress proxy (``--request-proxy``). The venv entry point is
bound as a folder (phase 3 step 4) so its interpreter resolves.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy
from sentriqon_api.scanning.sandbox import run_sandboxed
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

    def build_argv(self, job: JobSpec, report_path: str, proxy_url: str | None = None) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "schemathesis is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        argv = [
            binary,
            "run",
            str(spec["schema_url"]),
            "--checks",
            ",".join(str(check) for check in spec["checks"]),
            "--workers",
            str(spec["workers"]),
            "--max-response-time",
            str(max(1, job.max_duration_seconds)),
            "--hypothesis-derandomize",
        ]
        if proxy_url:
            argv.extend(["--request-proxy", proxy_url])
        argv.extend(["--junit-xml", report_path])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Guard first (ADR-0020), then run through the scoped proxy.
        # The schema URL itself is fetched by schemathesis through the
        # same --request-proxy, so it is checked here too.
        guard.check_url(self.prepare_job(job)["schema_url"])
        with tempfile.TemporaryDirectory(prefix="schemathesis-") as tmp:
            tmp_path = Path(tmp)
            report_path = str(tmp_path / "schemathesis.xml")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, report_path, proxy.url)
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
        return parse_schemathesis_junit(text, base_url=self.prepare_job(job)["schema_url"])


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
