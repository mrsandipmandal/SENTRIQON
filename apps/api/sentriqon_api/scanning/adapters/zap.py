"""OWASP ZAP adapter.

Builds an argv array (never a shell string) and parses a ZAP JSON report. The
adapter is unavailable unless a ZAP binary is installed in the worker image.
Runs inside the ADR-0020 scoped sandbox: the baseline script and ZAP
run through the host egress proxy (upstream chain config), with the
ZAP tree bound at /zap. The script only start-up inline (no docker)
when it believes it runs in a container (IS_CONTAINERIZED), so that
env is set and reports land in /zap/wrk, which binds the work dir
read-write. Report: the AF traditional-json report.
"""

from __future__ import annotations

import json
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

_RISK_TO_SEVERITY = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


class ZapAdapter(ScannerAdapter):
    plugin_id = "zap"
    name = "OWASP ZAP"
    version = "2.15.0"
    asset_types = ("web", "api")
    capabilities = ("passive_scan", "bounded_active_scan", "authenticated_scan")

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "zap-baseline.py not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.url_prefixes and not job.hosts:
            raise ValueError("ZAP requires at least one in-scope URL or host")
        if job.max_requests_per_second < 1:
            raise ValueError("max_requests_per_second must be >= 1")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        target = job.url_prefixes[0] if job.url_prefixes else f"https://{job.hosts[0]}"
        return {
            "target_url": target,
            "minutes": max(1, job.max_duration_seconds // 60),
            "ruleset": self.version,
        }

    def build_argv(self, job: JobSpec, report_path: str, proxy_url: str | None = None) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "ZAP is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        spec = self.prepare_job(job)
        # zap-baseline.py needs zapv2 from its venv; run it through the
        # venv interpreter beside the tree (ADR-0020). The entry is a
        # symlink into the tree, so resolve before going up: the venv
        # sits beside the tree root, not beside the symlink.
        resolved = Path(binary).resolve()
        venv_python = resolved.parent.parent / "venv" / "bin" / "python"
        prefix: list[str] = []
        if binary.endswith(".py") and venv_python.is_file():
            prefix = [str(venv_python)]
        argv = [
            *prefix,
            binary,
            "--auto",
            "-t",
            str(spec["target_url"]),
            "-J",
            Path(report_path).name,
            "-m",
            str(spec["minutes"]),
            "-I",
        ]
        if proxy_url:
            hostport = proxy_url.removeprefix("http://")
            host, _, port = hostport.rpartition(":")
            zap_options = (
                "-config connection.proxyChain.enabled=true"
                f" -config connection.proxyChain.hostName={host}"
                f" -config connection.proxyChain.port={port}"
            )
            argv.extend(["-z", zap_options + " -silent"])
        return argv

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        # Guard first (ADR-0020), then run through the scoped proxy.
        guard.check_url(self.prepare_job(job)["target_url"])
        with tempfile.TemporaryDirectory(prefix="zap-") as tmp:
            tmp_path = Path(tmp)
            # IS_CONTAINERIZED makes the script run ZAP inline instead
            # of shelling to docker (absent in the sandbox); its
            # reports then land in /zap/wrk, bound read-write below.
            # The tree binds entry by entry under an empty /zap dir so
            # the writable wrk mount can sit beside the read-only tree.
            report_path = str(tmp_path / "zap.json")
            with ScopedProxy(guard) as proxy:
                argv = self.build_argv(job, report_path, proxy.url)
                entry = Path(argv[1]) if argv[0].endswith("python") else Path(argv[0])
                zap_tree = entry.resolve().parent
                tree_binds: list[tuple[Path, str, bool]] = [
                    (child, f"/zap/{child.name}", False)
                    for child in sorted(zap_tree.iterdir())
                    if child.name != "wrk"
                ]
                tree_binds.append((tmp_path, "/zap/wrk", True))
                result = run_sandboxed(
                    argv,
                    tool_path=entry,
                    work_dir=tmp_path,
                    timeout=job.max_duration_seconds,
                    allow_unsandboxed=not load_settings().sandbox_binary_tools,
                    allow_network=True,
                    tool_dir=True,
                    extra_env={
                        "IS_CONTAINERIZED": "true",
                        "HOME": "/tmp",  # noqa: S108 - in-sandbox path only
                    },
                    extra_binds=tree_binds,
                )
            if result.returncode not in {0, 1, 2}:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            report = Path(report_path)
            if not report.is_file():
                raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
            data = json.loads(report.read_text(encoding="utf-8"))
        return parse_zap_report(data)


def parse_zap_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            risk = str(alert.get("riskdesc", alert.get("risk", "info"))).split(" ")[0]
            severity = _RISK_TO_SEVERITY.get(risk.lower(), "info")
            findings.append(
                RawFinding(
                    title=str(alert.get("name", "ZAP alert")),
                    category=str(alert.get("pluginid", "zap")),
                    severity=severity,
                    confidence=str(alert.get("confidence", "medium")).lower(),
                    affected_location=str(alert.get("url", site.get("name", ""))),
                    description=str(alert.get("desc", "")),
                    cwe_ids=[f"CWE-{alert['cweid']}"] if alert.get("cweid") else [],
                    standard_refs=["OWASP-ZAP"],
                    evidence=str(alert.get("evidence", "")),
                    raw={"pluginid": alert.get("pluginid")},
                )
            )
    return findings
