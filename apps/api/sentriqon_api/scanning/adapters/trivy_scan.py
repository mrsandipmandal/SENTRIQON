"""Trivy adapter (spec §5.9, §5.10).

Builds a fixed argv list and parses Trivy JSON. The adapter is unavailable
unless a ``trivy`` binary is installed in the worker image and its
vulnerability database cache is present. It scans only an
uploaded artifact path resolved by the worker; it never pulls from a remote
registry and never accepts a client-supplied image reference.

The scan runs inside the ADR-0014 sandbox with no network. The
vulnerability database is fetched on the host once into a cache
folder (``trivy fs --download-db-only --cache-dir <folder>``).
Trivy 0.58.0 stores the database in BoltDB and opens it
read-write; a plain read-only bind fails with ``read-only file
system`` (probed 2026-12-11). So the sandbox binds the cache
as an overlay at ``/ro/<cache name>`` (lower = host cache, never
written; upper = a per-run folder outside ``/work``), and fixed
argv passes that in-sandbox path as ``--cache-dir``. A post-run
size and time check on the host file still guards the result.
Fixed argv carries ``--skip-db-update``, ``--skip-check-update``
and ``--offline-scan`` so a scan never touches the network.
Pinned Trivy 0.58.0 has no ``--skip-version-check`` or
``--disable-telemetry`` flag (checked against ``trivy fs --help``);
those two names are refused by the binary itself, so they are
not sent.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.artifacts.source_archive import read_source_archive
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    AdapterUnavailable,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import run_sandboxed
from sentriqon_api.scanning.toolchain import (
    binary_health,
    require_binary,
    toolchain_status,
)

_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "unknown": "info",
}

#: Host folder of the pre-fetched vulnerability database (ADR-0015).
#: Bound in the sandbox as an overlay (lower = this folder).
TRIVY_DB_CACHE_DIR = Path.home() / ".local" / "sentriqon-tools" / "trivy-db-cache"


def _require_db_cache() -> Path:
    cache_dir = TRIVY_DB_CACHE_DIR
    if not (cache_dir / "db" / "trivy.db").is_file():
        raise AdapterUnavailable(
            "trivy vulnerability database is not fetched; fetch it on the host "
            "with: trivy fs --download-db-only --cache-dir "
            f"{cache_dir} (ADR-0015)"
        )
    return cache_dir


def _overlay_dirs(work_parent: Path) -> tuple[Path, Path]:
    """Make a fresh overlay upper and work dir under ``work_parent``.

    The caller deletes the whole tree after the run. The tree must
    sit beside the run work dir, not under it, so the work size
    watch does not count the upper bytes.
    """
    work_parent.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="overlay-", dir=work_parent))
    upper = base / "upper"
    workdir = base / "work"
    upper.mkdir()
    workdir.mkdir()
    return upper, workdir


def _unpack_artifact(artifact_path: Path, dest: Path) -> None:
    """Unpack the stored artifact into ``dest`` for a directory scan.

    Same safe reader as Checkov: links, devices, oversize members,
    and unsafe ``..`` names are refused before anything is written.
    Trivy does not look inside a stored zip, so the scan path is
    this directory under ``/work``, not the zip file itself.
    """
    members = read_source_archive(artifact_path.read_bytes())
    for member in members:
        target = dest / member.name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(member.data)


def _cache_state(cache_dir: Path) -> tuple[int, int]:
    stat = (cache_dir / "db" / "trivy.db").stat()
    return stat.st_size, stat.st_mtime_ns


def _chmod_traversable(path: Path) -> None:
    """Make a folder readable and removable; ignore links and files."""
    if path.is_symlink() or not path.is_dir():
        return
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _remove_tree(path: Path) -> None:
    """Delete the whole tree at ``path``; raise if a part stays behind.

    Overlayfs leaves a ``work/work`` folder with mode 000 in the
    overlay tree, and it can nest. A folder listing hides the
    inside of such a folder, so this walks the tree top-down:
    make one folder traversable, go inside it, clear its children,
    then remove it. A link is removed as a link; its target is
    never followed or chmodded. The tree is ours: every run folder
    is made fresh by this adapter.
    """
    if not (path.exists() or path.is_symlink()):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink()
        return
    _chmod_traversable(path)
    for child in sorted(path.iterdir(), key=lambda p: p.name, reverse=True):
        try:
            _remove_tree(child)
        except OSError:
            if child.is_symlink() or not child.is_dir():
                try:
                    child.unlink()
                except OSError:
                    pass
            else:
                _chmod_traversable(child)
                for grandchild in sorted(child.iterdir(), key=lambda p: p.name, reverse=True):
                    try:
                        _remove_tree(grandchild)
                    except OSError:
                        pass
    try:
        path.rmdir()
    except OSError as exc:
        raise RuntimeError(f"could not delete run folder {path}: {exc}") from exc


class TrivyAdapter(ScannerAdapter):
    plugin_id = "trivy"
    name = "Trivy"
    version = "0.58.0"
    asset_types = ("source", "cloud")
    capabilities = ("vulnerability_scan", "secret_scan", "config_scan", "sbom_generation")
    limitations = (
        "Runs only when trivy is installed in the worker image.",
        "Scans only stored worker artifact paths; no registry pull or remote clone.",
        "No image is built, pulled, or run.",
    )

    def health(self) -> AdapterHealth:
        return binary_health(self.plugin_id, "trivy not found")

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("Trivy requires at least one uploaded artifact")

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "path": item.path} for item in job.artifacts
            ]
        }

    def build_argv(self, job: JobSpec, report_path: str, cache_dir: str) -> list[str]:
        found_binary, found_version = toolchain_status(self.plugin_id)
        binary = require_binary(
            self.plugin_id,
            "Trivy is not installed in this worker image",
            binary=found_binary,
            installed=found_version,
        )
        if not job.artifacts:
            raise ValueError("Trivy requires at least one uploaded artifact")
        _require_db_cache()
        return [
            binary,
            "fs",
            "--scanners",
            "vuln,secret,config",
            "--cache-dir",
            cache_dir,
            "--skip-db-update",
            "--skip-check-update",
            "--offline-scan",
            "--format",
            "json",
            "--output",
            report_path,
            "--",
            job.artifacts[0].path,
        ]

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard
        self.validate_config(job)
        cache_dir = _require_db_cache()
        before = _cache_state(cache_dir)
        work_parent = cache_dir.parent / "trivy-work"
        work_parent.mkdir(parents=True, exist_ok=True)
        tmp_path = Path(tempfile.mkdtemp(prefix="trivy-run-", dir=work_parent))
        overlay_dir = tmp_path.parent / ("trivy-overlay-" + tmp_path.name)
        try:
            _unpack_artifact(Path(job.artifacts[0].path), tmp_path / "input")
            upper, owork = _overlay_dirs(overlay_dir)
            report_path = str(tmp_path / "trivy.json")
            argv = self.build_argv(job, report_path, str(cache_dir))
            scan_argv = [
                str(tmp_path / "input") if token == job.artifacts[0].path else token
                for token in argv
            ]
            result = run_sandboxed(
                scan_argv,
                tool_path=Path(scan_argv[0]),
                work_dir=tmp_path,
                input_path=Path(job.artifacts[0].path),
                overlay_dir=cache_dir,
                overlay_upper=upper,
                overlay_workdir=owork,
                timeout=job.max_duration_seconds,
                allow_unsandboxed=not load_settings().sandbox_binary_tools,
            )
            if result.returncode != 0:
                raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
            data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        finally:
            # No code path may skip the host cache guard or the cleanup.
            # A failed guard read counts as a change. Cleanup runs even
            # when the guard read fails, and a cleanup failure raises
            # instead of leaving run folders behind in silence.
            guard_error: OSError | None = None
            try:
                changed = _cache_state(cache_dir) != before
            except OSError as exc:
                changed = True
                guard_error = exc
            cleanup_error: Exception | None = None
            for folder in (tmp_path, overlay_dir):
                try:
                    _remove_tree(folder)
                except (OSError, RuntimeError) as exc:
                    if cleanup_error is None:
                        cleanup_error = exc
            if changed:
                raise RuntimeError(
                    "trivy scan modified the host vulnerability database; "
                    "refusing the result (ADR-0015)"
                ) from guard_error
            if cleanup_error is not None:
                raise RuntimeError(
                    f"could not delete trivy run folders: {cleanup_error}"
                ) from cleanup_error
        return parse_trivy_report(data)


def parse_trivy_report(data: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for vulnerability in result.get("Vulnerabilities", []) or []:
            severity = _SEVERITY.get(str(vulnerability.get("Severity", "UNKNOWN")).lower(), "info")
            cve = str(vulnerability.get("VulnerabilityID", "")) or "unknown CVE"
            pkg = str(vulnerability.get("PkgName", "unknown package"))
            installed = str(vulnerability.get("InstalledVersion", ""))
            fixed = str(vulnerability.get("FixedVersion", ""))
            findings.append(
                RawFinding(
                    title=f"{cve} in {pkg}",
                    category="dependency_vulnerability",
                    severity=severity,
                    confidence="high",
                    affected_location=f"artifact:{target}#{pkg}",
                    description=(
                        f"Trivy reports {cve} for {pkg}"
                        + (f" version {installed}" if installed else "")
                        + (f"; fixed in {fixed}" if fixed else "")
                        + "."
                    ),
                    cwe_ids=[],
                    standard_refs=["ISO27001-A.8.8"],
                    evidence=f"{cve} {pkg} {installed}".strip(),
                    raw={"cve": cve, "package": pkg},
                )
            )
        for secret in result.get("Secrets", []) or []:
            findings.append(
                RawFinding(
                    title="Trivy reported a possible secret",
                    category="source_secret_pattern",
                    severity="high",
                    confidence="medium",
                    affected_location=f"artifact:{target}#{secret.get('RuleID', 'secret')}",
                    description="Trivy reported a possible secret. Review and rotate it if real.",
                    cwe_ids=["CWE-798"],
                    evidence=str(secret.get("RuleID", "secret")),
                )
            )
        for misconfiguration in result.get("Misconfigurations", []) or []:
            findings.append(
                RawFinding(
                    title=str(misconfiguration.get("Title", "Trivy misconfiguration")),
                    category="iac_misconfiguration",
                    severity=_SEVERITY.get(
                        str(misconfiguration.get("Severity", "UNKNOWN")).lower(), "info"
                    ),
                    confidence="high",
                    affected_location=(
                        f"artifact:{target}#{misconfiguration.get('ID', 'misconfiguration')}"
                    ),
                    description=str(misconfiguration.get("Message", "")),
                    evidence=str(misconfiguration.get("Cause", "")),
                )
            )
    return findings
