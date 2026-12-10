"""Controlled availability (load) adapter skeleton (spec §5.12, §8.4, §8.5).

This phase does not send load traffic. The adapter validates the scope and
the hard budget, builds the fixed k6/Locust argv and the ramp plan, and
parses a supplied summary. If k6 or Locust is installed it still refuses to
run load until a later phase wires the bounded runner with health checks
and auto-stop. A plan that tries to run without a complete budget fails
validation here and again in the scope check.
"""

from __future__ import annotations

import shutil
from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    AdapterUnavailable,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.network import LoadBudget, budget_problems, plan_load


class AvailabilityAdapter(ScannerAdapter):
    plugin_id = "availability"
    name = "Controlled availability (load)"
    version = "1.0.0"
    asset_types = ("web", "api", "availability")
    capabilities = ("load_budget_validation", "ramp_plan", "k6_summary_parse")
    limitations = (
        "No load traffic was sent in this phase; validate_config only checks the budget and scope.",
        "k6/Locust execution needs a bounded runner with health checks and "
        "auto-stop; it is not wired yet.",
        "Production load still needs written authorization from the asset "
        "owner and any required provider (§5.12).",
    )

    def _k6(self) -> str | None:
        return shutil.which("k6")

    def _locust(self) -> str | None:
        return shutil.which("locust")

    def health(self) -> AdapterHealth:
        k6 = self._k6()
        locust = self._locust()
        k6_label = "found" if k6 else "not installed"
        locust_label = "found" if locust else "not installed"
        detail = f"k6={k6_label} locust={locust_label}"
        return AdapterHealth(self.plugin_id, True, self.version, detail)

    def _budget(self, job: JobSpec) -> LoadBudget:
        # The scope carries rate, concurrency and duration. Total requests and
        # the data budget are derived caps, stated in the plan so they can be
        # reviewed; they are not invented silently at run time.
        total = job.max_requests_per_second * job.max_duration_seconds
        return LoadBudget(
            max_requests_per_second=job.max_requests_per_second,
            max_concurrency=job.max_concurrency,
            max_duration_seconds=job.max_duration_seconds,
            max_total_requests=total,
            max_data_transfer_bytes=total * 8192,
        )

    def validate_config(self, job: JobSpec) -> None:
        if job.profile != "availability_controlled":
            raise ValueError(
                "load testing requires the availability_controlled profile "
                "with separate written approval (§8.4)"
            )
        if not job.url_prefixes and not job.hosts:
            raise ValueError("availability testing requires an in-scope URL or host")
        budget = self._budget(job)
        problems = budget_problems(budget)
        if problems:
            raise ValueError("load budget is incomplete: " + ", ".join(problems))

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        plan_budget = self._budget(job)
        stages = plan_load(plan_budget)
        return {
            "target_url": job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/",
            "budget": {
                "max_requests_per_second": plan_budget.max_requests_per_second,
                "max_concurrency": plan_budget.max_concurrency,
                "max_duration_seconds": plan_budget.max_duration_seconds,
                "max_total_requests": plan_budget.max_total_requests,
                "max_data_transfer_bytes": plan_budget.max_data_transfer_bytes,
            },
            "stages": [
                {
                    "index": stage.index,
                    "duration_seconds": stage.duration_seconds,
                    "target_requests_per_second": stage.target_requests_per_second,
                    "concurrency": stage.concurrency,
                    "planned_requests": stage.planned_requests,
                }
                for stage in stages
            ],
        }

    def build_argv(self, job: JobSpec, report_path: str) -> list[str]:
        """Fixed k6 argv for a later bounded runner. Refuses when k6 is absent."""
        binary = self._k6()
        if binary is None:
            raise AdapterUnavailable("k6 is not installed in this worker image")
        spec = self.prepare_job(job)
        return [
            binary,
            "run",
            "--out",
            f"json={report_path}",
            "--vus",
            str(spec["budget"]["max_concurrency"]),
            "--duration",
            f"{spec['budget']['max_duration_seconds']}s",
            str(spec["target_url"]),
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Scope check first: every target URL must pass the egress guard.
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}/"
        guard.check_url(target)
        self.validate_config(job)
        spec = self.prepare_job(job)
        stages = spec["stages"]
        return [
            RawFinding(
                title="Controlled load plan validated; no traffic sent",
                category="availability_plan",
                severity="info",
                confidence="high",
                affected_location=str(spec["target_url"]),
                description=(
                    "The availability_controlled profile, scope and hard budget "
                    "were validated and a gradual ramp plan was derived. No load "
                    "traffic was sent in this phase; the bounded runner with "
                    "health checks and auto-stop is separate work."
                ),
                cwe_ids=[],
                standard_refs=["ISO27001-A.8.7"],
                evidence=(
                    f"stages={len(stages)} "
                    f"max_rps={spec['budget']['max_requests_per_second']} "
                    f"duration={spec['budget']['max_duration_seconds']}s"
                ),
                raw={"budget": spec["budget"], "stages": stages},
            )
        ]


def parse_k6_summary(summary: dict[str, Any], target_url: str) -> list[RawFinding]:
    """Map a k6 summary JSON to findings. Pure parser; no traffic knowledge."""
    findings: list[RawFinding] = []
    metrics = summary.get("metrics", {})
    http_req_failed = metrics.get("http_req_failed", {})
    rate = http_req_failed.get("values", {}).get("rate")
    if isinstance(rate, (int, float)) and rate > 0.05:
        findings.append(
            RawFinding(
                title="Load run exceeded the error-rate stop threshold",
                category="availability_error_rate",
                severity="high",
                confidence="high",
                affected_location=target_url,
                description=f"http_req_failed rate was {rate:.2%}.",
                cwe_ids=["CWE-400"],
                standard_refs=["ISO27001-A.8.7"],
                evidence=f"rate={rate}",
            )
        )
    http_duration = metrics.get("http_req_duration", {}).get("values", {})
    p95 = http_duration.get("p(95)")
    if isinstance(p95, (int, float)) and p95 > 5000:
        findings.append(
            RawFinding(
                title="Load run latency exceeded the stop threshold",
                category="availability_latency",
                severity="medium",
                confidence="high",
                affected_location=target_url,
                description=f"p95 latency was {p95:.0f} ms.",
                cwe_ids=["CWE-400"],
                standard_refs=["ISO27001-A.8.7"],
                evidence=f"p95={p95}",
            )
        )
    return findings
