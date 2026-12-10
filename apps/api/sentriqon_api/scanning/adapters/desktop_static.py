"""Static Windows/macOS desktop artifact adapter (spec §5.6, §5.7).

Runs only in a worker, only on stored bytes, and never executes or installs
the sample. The artifact hash is re-verified before parsing, exactly like the
mobile adapter. External tools (Ghidra, BinSkim) are reported through
``health()``; this in-process parser needs none of them.
"""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.artifacts.macho import analyse_macho_binary
from sentriqon_api.scanning.artifacts.macos_app import analyse_mac_app_bytes
from sentriqon_api.scanning.artifacts.msi import analyse_msi
from sentriqon_api.scanning.artifacts.pe import analyse_pe_bytes
from sentriqon_api.scanning.artifacts.windows_package import analyse_appx
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    ArtifactRef,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard

SUPPORTED_KINDS = frozenset({"exe", "dll", "msi", "msix", "appx", "dmg", "pkg", "macho", "macapp"})


class DesktopStaticAdapter(ScannerAdapter):
    plugin_id = "desktop-static"
    name = "Sentriqon desktop static analysis"
    version = "1.0.0"
    asset_types = ("windows", "macos")
    capabilities = (
        "pe_header",
        "pe_hardening",
        "pe_authenticode_presence",
        "pe_imports",
        "pe_dotnet",
        "msi_summary",
        "appx_manifest",
        "macho_header",
        "macos_app_bundle",
    )
    limitations = (
        "Static only: no sample was executed, installed or loaded.",
        "No Ghidra decompilation and no BinSkim rule run in this phase; "
        "check health() for those external tools.",
        "Authenticode / code-signature presence is checked, not chain trust.",
        "MSI table contents, DMG/PKG internals and .NET IL are not analysed.",
        "No VM or dynamic runner exists yet (§5.6, §5.7).",
    )

    def health(self) -> AdapterHealth:
        ghidra = shutil.which("ghidraRun") or shutil.which("analyzeHeadless")
        binskim = shutil.which("BinSkim")
        detail = (
            "in-process static parser;"
            f" ghidra={'found' if ghidra else 'not installed'};"
            f" binskim={'found' if binskim else 'not installed'}"
        )
        return AdapterHealth(self.plugin_id, True, self.version, detail)

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("desktop-static requires at least one uploaded artifact")
        for artifact in job.artifacts:
            if artifact.kind not in SUPPORTED_KINDS:
                raise ValueError(f"unsupported artifact kind: {artifact.kind}")

    def prepare_job(self, job: JobSpec) -> dict[str, object]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "sha256": item.sha256} for item in job.artifacts
            ]
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard  # no network access at all
        findings: list[RawFinding] = []
        for artifact in job.artifacts:
            findings.extend(self._analyse(artifact))
        return findings

    def _read(self, artifact: ArtifactRef) -> bytes | list[RawFinding]:
        location = f"artifact:{artifact.id}#{artifact.kind}"
        try:
            data = Path(artifact.path).read_bytes()
        except OSError:
            return [
                RawFinding(
                    title="Uploaded artifact could not be read",
                    category="artifact_unavailable",
                    severity="info",
                    confidence="high",
                    affected_location=location,
                    description=(
                        "The stored bytes are gone or unreadable, so this artifact "
                        "was not analysed."
                    ),
                    standard_refs=["OWASP-WSTG-CONFIG-09"],
                    evidence=f"artifact id {artifact.id}",
                )
            ]
        digest = hashlib.sha256(data).hexdigest()
        if digest != artifact.sha256:
            return [
                RawFinding(
                    title="Artifact content does not match its recorded hash",
                    category="artifact_tampered",
                    severity="high",
                    confidence="high",
                    affected_location=location,
                    description=(
                        "The stored bytes hash differently from the digest recorded at "
                        "intake. The analysis was aborted; investigate storage integrity."
                    ),
                    cwe_ids=["CWE-345"],
                    standard_refs=["OWASP-WSTG-CONFIG-09"],
                    evidence=f"expected {artifact.sha256}, observed {digest}",
                )
            ]
        return data

    def _summary(self, kind: str, artifact: ArtifactRef, label: str) -> RawFinding:
        return RawFinding(
            title=f"{kind.upper()} artifact analysed statically",
            category="artifact_inventory",
            severity="info",
            confidence="high",
            affected_location=f"artifact:{artifact.id}",
            description=(
                f"Parsed {artifact.filename} ({artifact.size_bytes} bytes) as a "
                f"{kind}; identifier {label or 'unknown'}. "
                "Findings describe declared headers and manifests only."
            ),
            standard_refs=["OWASP-WSTG-CONFIG-09"],
            evidence=f"sha256 {artifact.sha256}",
        )

    def _analyse(self, artifact: ArtifactRef) -> list[RawFinding]:
        location = f"artifact:{artifact.id}#{artifact.kind}"
        data = self._read(artifact)
        if isinstance(data, list):
            return data
        try:
            if artifact.kind in {"exe", "dll"}:
                pe_info, findings = analyse_pe_bytes(data, artifact.filename)
                kind_label = "DLL" if pe_info.is_dll else "EXE"
                label = f"{pe_info.machine} {kind_label} imports={len(pe_info.imported_dlls)}"
                return [*findings, self._summary(artifact.kind, artifact, label)]
            if artifact.kind == "msi":
                msi_info, findings = analyse_msi(data, artifact.filename)
                label = (
                    f"streams={len(msi_info.stream_names)} author={msi_info.author or 'unknown'}"
                )
                return [*findings, self._summary(artifact.kind, artifact, label)]
            if artifact.kind in {"msix", "appx"}:
                appx_report = analyse_appx(data, artifact.filename)
                manifest = appx_report.manifest
                label = (
                    f"{manifest.identity_name} v{manifest.version} "
                    f"capabilities={len(manifest.capabilities)}"
                )
                return [*list(appx_report.findings), self._summary(artifact.kind, artifact, label)]
            if artifact.kind == "macho":
                _bundle, findings = analyse_macho_binary(data, artifact.filename)
                return [*findings, self._summary(artifact.kind, artifact, artifact.filename)]
            if artifact.kind in {"macapp", "dmg", "pkg"}:
                mac_report = analyse_mac_app_bytes(data)
                return [
                    *list(mac_report.findings),
                    self._summary(artifact.kind, artifact, mac_report.app.bundle_id),
                ]
        except ArtifactError as exc:
            return [
                RawFinding(
                    title="Artifact could not be parsed",
                    category="artifact_parse_error",
                    severity="info",
                    confidence="high",
                    affected_location=location,
                    description=(
                        f"The package failed safety or format validation ({exc.code}): "
                        f"{exc.detail}. No conclusion is drawn about this app."
                    ),
                    standard_refs=["OWASP-WSTG-CONFIG-09"],
                    evidence=f"{exc.code}: {exc.detail}",
                )
            ]
        return []
