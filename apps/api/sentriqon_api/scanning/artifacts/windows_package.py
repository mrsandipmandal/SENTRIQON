"""Windows MSIX/APPX package analysis (spec §5.6).

MSIX/APPX is a ZIP. We read `AppxManifest.xml` only: declared capabilities,
entry points and minimum/maximum OS versions. The manifest has no DTD rule of
its own here — it is refused if it declares one, exactly like an Android text
manifest. Nothing is installed or executed.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from sentriqon_api.scanning.artifacts.container import ArtifactError, read_member
from sentriqon_api.scanning.contracts import RawFinding

_MANIFEST = "AppxManifest.xml"

_PRIVILEGED_CAPABILITIES = frozenset(
    {
        "runFullTrust",
        "internetClientServer",
        "allJoyn",
        "enterpriseAuthentication",
        "broadFileSystemAccess",
        "backgroundMediaRecording",
        "location",
        "microphone",
        "webcam",
        "contacts",
        "calendar",
        "phoneCall",
        "userAccountInformation",
        "objects3D",
        "musicLibrary",
    }
)


@dataclass
class AppxManifest:
    identity_name: str = ""
    publisher: str = ""
    version: str = ""
    min_version: str = ""
    max_version: str = ""
    capabilities: list[str] = field(default_factory=list)
    entry_points: list[str] = field(default_factory=list)
    run_full_trust: bool = False


@dataclass(frozen=True)
class AppxReport:
    manifest: AppxManifest
    findings: tuple[RawFinding, ...]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def read_manifest(data: bytes) -> AppxManifest:
    try:
        raw = read_member(data, _MANIFEST, max_bytes=4 * 1024 * 1024)
    except ArtifactError:
        raise
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ArtifactError(
            "unsafe_manifest", "AppxManifest.xml declares a DTD; refused as untrusted input"
        )
    try:
        root = ET.fromstring(raw)  # noqa: S314
    except ET.ParseError as exc:
        raise ArtifactError(
            "malformed_manifest", f"AppxManifest.xml is not valid XML: {exc}"
        ) from exc
    if _local(root.tag) != "Package":
        raise ArtifactError("malformed_manifest", "AppxManifest.xml root is not Package")

    manifest = AppxManifest()
    for node in root.iter():
        tag = _local(node.tag)
        if tag == "Identity":
            manifest.identity_name = node.attrib.get("Name", "")
            manifest.publisher = node.attrib.get("Publisher", "")
            manifest.version = node.attrib.get("Version", "")
        elif tag == "MinVersion":
            manifest.min_version = node.attrib.get("Version", "") or node.text or ""
        elif tag == "MaxVersion":
            manifest.max_version = node.attrib.get("Version", "") or node.text or ""
        elif tag == "Capability":
            name = node.attrib.get("Name", "")
            if name:
                manifest.capabilities.append(name)
        elif tag == "Application":
            entry = node.attrib.get("EntryPoint", "")
            if entry:
                manifest.entry_points.append(entry)
    manifest.run_full_trust = "runFullTrust" in manifest.capabilities
    return manifest


def analyse_manifest(manifest: AppxManifest, package_name: str) -> list[RawFinding]:
    location = f"appx:{manifest.identity_name or package_name}"
    findings: list[RawFinding] = []

    if manifest.run_full_trust:
        findings.append(
            RawFinding(
                title="Package requests runFullTrust capability",
                category="windows_appx_fulltrust",
                severity="high",
                confidence="high",
                affected_location=f"{location}#Capabilities",
                description=(
                    "runFullTrust lets the packaged process run as a classic desktop "
                    "app outside the AppContainer sandbox. Confirm the trust model "
                    "for this package."
                ),
                cwe_ids=["CWE-250"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="Capability runFullTrust",
            )
        )

    privileged = sorted(set(manifest.capabilities) & _PRIVILEGED_CAPABILITIES)
    if privileged:
        findings.append(
            RawFinding(
                title="Package declares privileged capabilities",
                category="windows_appx_capabilities",
                severity="info",
                confidence="high",
                affected_location=f"{location}#Capabilities",
                description=(
                    "Declared capabilities widen what the package may do: "
                    + ", ".join(privileged)
                    + ". Each one must match the product purpose."
                ),
                cwe_ids=["CWE-250"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="\n".join(privileged),
            )
        )

    if not manifest.min_version:
        findings.append(
            RawFinding(
                title="Minimum OS version is not declared",
                category="windows_appx_metadata",
                severity="info",
                confidence="medium",
                affected_location=f"{location}#Dependencies",
                description=(
                    "AppxManifest.xml has no MinVersion; the supported Windows baseline is unknown."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="MinVersion missing",
            )
        )
    return findings


def analyse_appx(data: bytes, package_name: str) -> AppxReport:
    manifest = read_manifest(data)
    return AppxReport(
        manifest=manifest,
        findings=tuple(analyse_manifest(manifest, package_name)),
    )
