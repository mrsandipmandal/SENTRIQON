"""Mach-O binary analysis for standalone macOS binaries (spec §5.7).

Reuses the header/encryption checks from the IPA reader and adds load-command
facts a desktop binary carries: install-name/library paths (unsafe loading),
entitlement-adjacent flags, and code-signature presence. Static and offline;
nothing is loaded or executed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from sentriqon_api.scanning.artifacts.apple import parse_macho
from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.contracts import RawFinding

LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x18 | 0x80000000
LC_REEXPORT_DYLIB = 0x1F
LC_CODE_SIGNATURE = 0x1D

_DYLIB_COMMANDS = frozenset({LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_ID_DYLIB})


@dataclass
class MachOBundle:
    is_64_bit: bool = False
    pie: bool = False
    encrypted: bool = False
    cpu_type: int = 0
    signed: bool = False
    libraries: list[str] = field(default_factory=list)
    install_name: str = ""


def _dylib_name(data: bytes, offset: int, cmdsize: int) -> str:
    if offset + 8 > len(data):
        raise ArtifactError("malformed_binary", "load command runs past the file")
    name_off = struct.unpack_from("<I", data, offset + 8)[0]
    start = offset + name_off
    if start >= len(data) or start >= offset + cmdsize:
        return ""
    end = data.find(b"\x00", start, offset + cmdsize)
    if end < 0:
        end = min(len(data), offset + cmdsize)
    return data[start:end].decode("utf-8", errors="replace")


def parse_machobundle(data: bytes) -> MachOBundle:
    """Parse load commands without executing or loading anything."""
    info = parse_macho(data)
    bundle = MachOBundle(
        is_64_bit=info.is_64_bit,
        pie=info.pie,
        encrypted=info.encrypted,
        cpu_type=info.cpu_type,
    )

    magic = struct.unpack_from("<I", data, 0)[0]
    is_64 = magic == 0xFEEDFACF
    ncmds = struct.unpack_from("<I", data, 16)[0]
    cursor = 32 if is_64 else 28
    for _ in range(max(0, min(ncmds, 4096))):
        if cursor + 8 > len(data):
            raise ArtifactError("malformed_binary", "load command runs past the file")
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > len(data):
            raise ArtifactError("malformed_binary", "load command size is invalid")
        if cmd in _DYLIB_COMMANDS:
            name = _dylib_name(data, cursor, cmdsize)
            if name:
                if cmd == LC_ID_DYLIB:
                    bundle.install_name = name
                else:
                    bundle.libraries.append(name)
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize >= 16:
                _off, size = struct.unpack_from("<II", data, cursor + 8)
                bundle.signed = size > 0
        cursor += cmdsize
    return bundle


def analyse_machobundle(bundle: MachOBundle, filename: str) -> list[RawFinding]:
    location = f"macho:{filename}"
    findings: list[RawFinding] = []

    if not bundle.pie:
        findings.append(
            RawFinding(
                title="Mach-O binary is not position-independent",
                category="macos_binary_hardening",
                severity="medium",
                confidence="high",
                affected_location=location,
                description=(
                    "The MH_PIE flag is absent, so the binary loads at a fixed "
                    "address and gains no ASLR."
                ),
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-1"],
                evidence="MH_PIE flag not set",
            )
        )
    if not bundle.signed:
        findings.append(
            RawFinding(
                title="Mach-O binary has no code signature",
                category="macos_unsigned",
                severity="medium",
                confidence="high",
                affected_location=location,
                description=(
                    "No LC_CODE_SIGNATURE load command declares a signature. macOS "
                    "Gatekeeper cannot verify publisher or integrity for this binary."
                ),
                cwe_ids=["CWE-347"],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                evidence="LC_CODE_SIGNATURE absent or empty",
            )
        )
    world = [
        name
        for name in bundle.libraries
        if name.startswith("@rpath/") or name.startswith("/") or name.startswith("./")
    ]
    if world:
        findings.append(
            RawFinding(
                title="Binary loads a library by a relative or world-writable path",
                category="macos_unsafe_library_loading",
                severity="medium",
                confidence="medium",
                affected_location=location,
                description=(
                    "Linked libraries resolved through @rpath, ./ or /tmp can be "
                    "planted by another local user: " + ", ".join(sorted(set(world))[:10])
                ),
                cwe_ids=["CWE-427"],
                standard_refs=["OWASP-MASVS-2.0:PLATFORM-3"],
                evidence="\n".join(sorted(set(world))[:10]),
            )
        )
    if bundle.encrypted:
        findings.append(
            RawFinding(
                title="Mach-O binary is encrypted",
                category="macos_binary_encrypted",
                severity="info",
                confidence="high",
                affected_location=location,
                description=(
                    "LC_ENCRYPTION_INFO reports an encrypted text segment, so "
                    "static review is limited to load-command metadata."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-MASVS-2.0:RESILIENCE-4"],
                evidence="LC_ENCRYPTION_INFO cryptid != 0",
            )
        )
    return findings


def analyse_macho_binary(data: bytes, filename: str) -> tuple[MachOBundle, list[RawFinding]]:
    bundle = parse_machobundle(data)
    return bundle, analyse_machobundle(bundle, filename)
