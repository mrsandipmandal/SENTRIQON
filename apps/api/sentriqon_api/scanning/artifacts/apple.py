"""iOS package analysis: ATS, URL schemes, binary hardening (spec §5.5).

Static and offline. The IPA is read as bytes; the Mach-O header is inspected for
PIE and FairPlay encryption. Nothing is executed or trusted.
"""

from __future__ import annotations

import plistlib
import struct
from dataclasses import dataclass, field
from typing import Any

from sentriqon_api.scanning.artifacts.container import ArtifactError, find_members, read_member
from sentriqon_api.scanning.contracts import RawFinding

_MH_PIE = 0x200000
_FAT_MAGIC = 0xCAFEBABE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_MAGIC_32 = 0xFEEDFACE
_LC_ENCRYPTION_INFO = 0x21
_LC_ENCRYPTION_INFO_64 = 0x2C


@dataclass(frozen=True)
class MachOInfo:
    cpu_type: int
    is_64_bit: bool
    pie: bool
    encrypted: bool


@dataclass
class AppleBundle:
    bundle_id: str = ""
    executable: str = ""
    minimum_os: str = ""
    arbitrary_loads: bool = False
    web_content_loads: bool = False
    url_schemes: list[str] = field(default_factory=list)
    macho: MachOInfo | None = None


@dataclass(frozen=True)
class IpaReport:
    bundle: AppleBundle
    findings: tuple[RawFinding, ...]


def parse_macho(data: bytes) -> MachOInfo:
    """Read only what the load commands state; no disassembly, no execution."""
    if len(data) < 32:
        raise ArtifactError("malformed_binary", "Mach-O header is truncated")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == _FAT_MAGIC:
        count = struct.unpack_from(">I", data, 4)[0]
        if not 1 <= count <= 64:
            raise ArtifactError(
                "malformed_binary", "fat binary declares an implausible slice count"
            )
        offset, size = struct.unpack_from(">II", data, 16)
        if offset + size > len(data) or size == 0:
            raise ArtifactError("malformed_binary", "fat binary slice is out of bounds")
        return parse_macho(data[offset : offset + size])

    little = struct.unpack_from("<I", data, 0)[0]
    if little not in (_MH_MAGIC_64, _MH_MAGIC_32):
        raise ArtifactError("malformed_binary", "not a Mach-O executable")

    is_64 = little == _MH_MAGIC_64
    _cputype, _cpusubtype = struct.unpack_from("<ii", data, 4)
    ncmds, _sizeofcmds, flags = struct.unpack_from("<III", data, 16)
    cursor = 32 if is_64 else 28
    encrypted = False
    for _ in range(max(0, min(ncmds, 4096))):
        if cursor + 8 > len(data):
            raise ArtifactError("malformed_binary", "load command runs past the file")
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > len(data):
            raise ArtifactError("malformed_binary", "load command size is invalid")
        if cmd in (_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64):
            if cmdsize >= 20:
                cryptid = struct.unpack_from("<I", data, cursor + 16)[0]
                encrypted = encrypted or cryptid != 0
        cursor += cmdsize

    return MachOInfo(
        cpu_type=abs(_cputype),
        is_64_bit=is_64,
        pie=bool(flags & _MH_PIE),
        encrypted=encrypted,
    )


def _info_plist(data: bytes) -> tuple[str, dict[str, Any]]:
    members = find_members(
        data, lambda name: name.startswith("Payload/") and name.endswith(".app/Info.plist")
    )
    if not members:
        raise ArtifactError("member_missing", "IPA has no Payload/*.app/Info.plist")
    member = sorted(members, key=len)[0]
    try:
        parsed = plistlib.loads(read_member(data, member, max_bytes=4 * 1024 * 1024))
    except (plistlib.InvalidFileException, ValueError) as exc:
        raise ArtifactError("malformed_manifest", f"Info.plist is unreadable: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ArtifactError("malformed_manifest", "Info.plist is not a dictionary")
    return member, parsed


def read_bundle(data: bytes) -> AppleBundle:
    member, info = _info_plist(data)
    app_root = member.rsplit("/", 1)[0]
    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else {}
    bundle = AppleBundle(
        bundle_id=str(info.get("CFBundleIdentifier", "")),
        executable=str(info.get("CFBundleExecutable", "")),
        minimum_os=str(info.get("MinimumOSVersion", "")),
        arbitrary_loads=bool(ats.get("NSAllowsArbitraryLoads", False)),
        web_content_loads=bool(ats.get("NSAllowsArbitraryLoadsInWebContent", False)),
    )
    for entry in info.get("CFBundleURLTypes", []) or []:
        if isinstance(entry, dict):
            for scheme in entry.get("CFBundleURLSchemes", []) or []:
                bundle.url_schemes.append(str(scheme))
    if bundle.executable:
        binary = f"{app_root}/{bundle.executable}"
        try:
            bundle.macho = parse_macho(read_member(data, binary, max_bytes=256 * 1024 * 1024))
        except ArtifactError:
            bundle.macho = None
    return bundle


def analyse_bundle(bundle: AppleBundle) -> list[RawFinding]:
    findings: list[RawFinding] = []
    location = f"ipa:{bundle.bundle_id or 'unknown'}"

    if bundle.arbitrary_loads:
        findings.append(
            RawFinding(
                title="App Transport Security is disabled globally",
                category="ios_ats",
                severity="high",
                confidence="high",
                affected_location=f"{location}#NSAppTransportSecurity",
                description=(
                    "NSAllowsArbitraryLoads=true lets the app make cleartext HTTP "
                    "requests to any host, defeating ATS for the whole bundle."
                ),
                cwe_ids=["CWE-319"],
                standard_refs=["OWASP-MASVS-2.0:NETWORK-1"],
                evidence="NSAllowsArbitraryLoads = true",
            )
        )
    elif bundle.web_content_loads:
        findings.append(
            RawFinding(
                title="App Transport Security is relaxed for web content",
                category="ios_ats",
                severity="medium",
                confidence="high",
                affected_location=f"{location}#NSAppTransportSecurity",
                description=(
                    "NSAllowsArbitraryLoadsInWebContent=true permits cleartext "
                    "requests inside embedded web views."
                ),
                cwe_ids=["CWE-319"],
                standard_refs=["OWASP-MASVS-2.0:NETWORK-1"],
                evidence="NSAllowsArbitraryLoadsInWebContent = true",
            )
        )

    if bundle.url_schemes:
        findings.append(
            RawFinding(
                title="Custom URL scheme handler is registered",
                category="ios_url_scheme",
                severity="low",
                confidence="high",
                affected_location=f"{location}#CFBundleURLTypes",
                description=(
                    "Custom schemes can be claimed by another app; every handler "
                    "must authenticate its input. Review each deep link: "
                    + ", ".join(sorted(set(bundle.url_schemes)))
                ),
                cwe_ids=["CWE-939"],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-3"],
                evidence="\n".join(sorted(set(bundle.url_schemes))),
            )
        )

    if bundle.macho is not None:
        if not bundle.macho.pie:
            findings.append(
                RawFinding(
                    title="Mach-O binary is not position-independent",
                    category="ios_binary_hardening",
                    severity="medium",
                    confidence="high",
                    affected_location=f"{location}#{bundle.executable}",
                    description=(
                        "The MH_PIE flag is absent, so the executable loads at a "
                        "fixed address and gains no ASLR."
                    ),
                    cwe_ids=["CWE-693"],
                    standard_refs=["OWASP-MASVS-2.0:RESILIENCE-1"],
                    evidence="MH_PIE flag not set",
                )
            )
        if bundle.macho.encrypted:
            findings.append(
                RawFinding(
                    title="Main binary is FairPlay-encrypted",
                    category="ios_binary_encrypted",
                    severity="info",
                    confidence="high",
                    affected_location=f"{location}#{bundle.executable}",
                    description=(
                        "The text segment is encrypted by the App Store, so static "
                        "review of this build is limited to metadata."
                    ),
                    cwe_ids=[],
                    standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                    evidence="LC_ENCRYPTION_INFO cryptid != 0",
                )
            )
    if not bundle.minimum_os:
        findings.append(
            RawFinding(
                title="Minimum OS version is not declared",
                category="ios_metadata",
                severity="info",
                confidence="medium",
                affected_location=f"{location}#MinimumOSVersion",
                description=(
                    "Info.plist has no MinimumOSVersion; the supported baseline is unknown."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-7"],
                evidence="MinimumOSVersion missing",
            )
        )
    return findings


def analyse_ipa(data: bytes) -> IpaReport:
    bundle = read_bundle(data)
    return IpaReport(bundle=bundle, findings=tuple(analyse_bundle(bundle)))
