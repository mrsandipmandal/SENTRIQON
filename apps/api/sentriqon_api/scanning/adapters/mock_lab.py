"""Deterministic lab adapter for integration tests and demos.

It never touches the network: it emits fixed findings after checking each
affected location against the egress allowlist, so tests exercise the whole
normalise/persist path without a scanner binary.
"""

from __future__ import annotations

from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard


class MockLabAdapter(ScannerAdapter):
    plugin_id = "mock-lab"
    name = "Sentriqon Lab Adapter"
    version = "1.0.0"
    asset_types = ("web", "api")
    capabilities = ("passive_scan", "bounded_active_scan")

    def health(self) -> AdapterHealth:
        return AdapterHealth(self.plugin_id, True, self.version, "in-process lab adapter")

    def validate_config(self, job: JobSpec) -> None:
        if not job.hosts:
            raise ValueError("job has no in-scope hosts")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {"targets": list(job.hosts), "profile": job.profile}

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        base = job.url_prefixes[0].rstrip("/") if job.url_prefixes else f"https://{job.hosts[0]}"
        login_url = f"{base}/login"
        guard.check_url(login_url)

        return [
            RawFinding(
                title="Missing security headers on authentication page",
                category="security_misconfiguration",
                severity="medium",
                confidence="high",
                affected_location=login_url,
                description="CSP and HSTS headers are absent from the login response.",
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-ASVS-5.0:14.4.1"],
                evidence=(
                    "GET /login HTTP/1.1\n"
                    "Authorization: Bearer SECRET-TOKEN-123\n"
                    "Set-Cookie: session=abc123; Secure; HttpOnly\n"
                    "HTTP/1.1 200 OK\n"
                ),
                raw={"adapter": self.plugin_id, "check": "headers"},
            ),
            RawFinding(
                title="Server version disclosed in response header",
                category="information_disclosure",
                severity="low",
                confidence="medium",
                affected_location=f"{base}/",
                description="The Server header reveals a specific version.",
                cwe_ids=["CWE-200"],
                standard_refs=["OWASP-WSTG-4.2:INFO-02"],
                evidence="Server: nginx/1.18.0\nX-Powered-By: PHP/7.4\n",
                raw={"adapter": self.plugin_id, "check": "banner"},
            ),
        ]
