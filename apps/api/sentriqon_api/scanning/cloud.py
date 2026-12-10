"""Cloud, source, and supply-chain scope rules (spec §5.9, §5.10, §8.2).

Pure logic, no I/O. Cloud posture comes from customer-supplied IaC/Kubernetes
templates and tool reports. Source review comes from uploaded source archives
and supplied SBOM documents. Nothing here opens a network connection, reads
a cloud account, clones a repository, or runs an external scanner.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

MAX_COMPONENTS = 10_000
MAX_TOTAL_BYTES = 64 * 1024 * 1024


class CloudValidationError(ValueError):
    """A cloud/source document is malformed or unsafe to accept."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class SbomComponent:
    name: str
    version: str
    purl: str
    licenses: tuple[str, ...]


@dataclass(frozen=True)
class SbomDocument:
    format: str
    components: tuple[SbomComponent, ...]


def parse_sbom(data: bytes | str) -> SbomDocument:
    """Parse a CycloneDX or SPDX-JSON SBOM supplied by the customer.

    Only component names, versions, package URLs and SPDX license ids are
    read. Tool output is untrusted and must not carry credentials.
    """
    if isinstance(data, bytes):
        if len(data) > MAX_TOTAL_BYTES:
            raise CloudValidationError("document_too_large", "document exceeds the size limit")
        text = data.decode("utf-8", errors="replace")
    else:
        text = data
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise CloudValidationError("invalid_json", "document is not valid JSON") from exc
    if not isinstance(value, dict):
        raise CloudValidationError("invalid_sbom", "SBOM must be a JSON object")
    if "bomFormat" in value or "components" in value:
        return _parse_cyclonedx(value)
    if "spdxVersion" in value or "packages" in value:
        return _parse_spdx(value)
    raise CloudValidationError("unsupported_sbom", "SBOM format is not CycloneDX or SPDX JSON")


def _parse_cyclonedx(value: dict[str, object]) -> SbomDocument:
    raw_components = value.get("components")
    if not isinstance(raw_components, list):
        raise CloudValidationError("invalid_sbom", "CycloneDX SBOM has no components list")
    if len(raw_components) > MAX_COMPONENTS:
        raise CloudValidationError("sbom_too_large", "SBOM has too many components")
    components: list[SbomComponent] = []
    for item in raw_components:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        version = str(item.get("version") or "").strip()
        purl = str(item.get("purl") or "").strip()
        licenses: list[str] = []
        raw_licenses = item.get("licenses")
        if isinstance(raw_licenses, list):
            for entry in raw_licenses:
                if isinstance(entry, dict):
                    if isinstance(entry.get("expression"), str):
                        licenses.append(str(entry["expression"]).strip())
                    lic = entry.get("license")
                    if isinstance(lic, dict) and isinstance(lic.get("id"), str):
                        licenses.append(str(lic["id"]).strip())
        components.append(
            SbomComponent(name=name, version=version, purl=purl, licenses=tuple(licenses))
        )
    return SbomDocument(format="cyclonedx", components=tuple(components))


def _parse_spdx(value: dict[str, object]) -> SbomDocument:
    raw_packages = value.get("packages")
    if not isinstance(raw_packages, list):
        raise CloudValidationError("invalid_sbom", "SPDX SBOM has no packages list")
    if len(raw_packages) > MAX_COMPONENTS:
        raise CloudValidationError("sbom_too_large", "SBOM has too many packages")
    components: list[SbomComponent] = []
    for item in raw_packages:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        version = str(item.get("versionInfo") or "").strip()
        purl = ""
        refs = item.get("externalRefs")
        if isinstance(refs, list):
            for ref in refs:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = str(ref.get("referenceLocator") or "").strip()
        concluded = str(item.get("licenseConcluded") or "").strip()
        declared = str(item.get("licenseDeclared") or "").strip()
        licenses = tuple(x for x in (concluded, declared) if x and x != "NOASSERTION")
        components.append(SbomComponent(name=name, version=version, purl=purl, licenses=licenses))
    return SbomDocument(format="spdx", components=tuple(components))
