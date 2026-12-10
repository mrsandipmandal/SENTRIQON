"""Static mobile artifact adapter (spec §5.4, §5.5).

Runs only in a worker, only on stored bytes, and never executes the sample. The
artifact hash is re-verified before parsing so a file swapped on disk cannot be
silently attributed to the scan that was approved.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from sentriqon_api.scanning.artifacts.android import analyse_apk
from sentriqon_api.scanning.artifacts.apple import analyse_ipa
from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    ArtifactRef,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard


class MobileStaticAdapter(ScannerAdapter):
    plugin_id = "mobile-static"
    name = "Sentriqon mobile static analysis"
    version = "1.0.0"
    asset_types = ("android", "ios")
    capabilities = (
        "android_manifest",
        "android_component_exposure",
        "ios_info_plist",
        "ios_ats",
        "macho_header",
    )
    limitations = (
        "Static only: no emulator, device or runtime instrumentation ran.",
        "DEX/native code is not decompiled; secrets in code are not examined.",
        "iOS entitlements and code signature are not parsed.",
        "Play Integrity / jailbreak detection cannot be judged from bytes alone.",
    )

    def health(self) -> AdapterHealth:
        return AdapterHealth(self.plugin_id, True, self.version, "in-process static parser")

    def validate_config(self, job: JobSpec) -> None:
        if not job.artifacts:
            raise ValueError("mobile-static requires at least one uploaded artifact")
        for artifact in job.artifacts:
            if artifact.kind not in {"apk", "ipa"}:
                raise ValueError(f"unsupported artifact kind: {artifact.kind}")

    def prepare_job(self, job: JobSpec) -> dict[str, object]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "sha256": item.sha256}
                for item in job.artifacts
            ]
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard  # no network access at all
        findings: list[RawFinding] = []
        for artifact in job.artifacts:
            findings.extend(self._analyse(artifact))
        return findings

    def _analyse(self, artifact: ArtifactRef) -> list[RawFinding]:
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
                    standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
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
                    standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                    evidence=f"expected {artifact.sha256}, observed {digest}",
                )
            ]

        try:
            if artifact.kind == "apk":
                report = analyse_apk(data)
                findings = list(report.findings)
                findings.append(self._summary("apk", artifact, report.app.package))
                return findings
            if artifact.kind == "ipa":
                ipa = analyse_ipa(data)
                findings = list(ipa.findings)
                findings.append(self._summary("ipa", artifact, ipa.bundle.bundle_id))
                return findings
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
                    standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                    evidence=f"{exc.code}: {exc.detail}",
                )
            ]
        return []

    def _summary(self, kind: str, artifact: ArtifactRef, identifier: str) -> RawFinding:
        return RawFinding(
            title=f"{kind.upper()} package analysed statically",
            category="artifact_inventory",
            severity="info",
            confidence="high",
            affected_location=f"artifact:{artifact.id}",
            description=(
                f"Parsed {artifact.filename} ({artifact.size_bytes} bytes) as a "
                f"{kind}; bundle identifier {identifier or 'unknown'}. "
                "Findings above describe declared configuration only."
            ),
            standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
            evidence=f"sha256 {artifact.sha256}",
        )
