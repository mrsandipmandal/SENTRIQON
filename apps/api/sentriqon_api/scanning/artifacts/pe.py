"""Windows PE analysis: headers, hardening flags, signing, imports (spec §5.6).

Static and offline. The PE file is parsed from bytes under strict bounds
checks; nothing is loaded, resolved or executed. Findings assert only what the
headers declare (ASLR, DEP/NX, CFG, Authenticode presence, .NET runtime).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.contracts import RawFinding

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000

IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_FILE_RELOCS_STRIPPED = 0x0001

IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE = 0x8000

# Data directory indexes.
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4  # Authenticode certificate table (file offset, not RVA)
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_LOAD_CONFIG = 10
DIR_DELAY_IMPORT = 13
DIR_COM_DESCRIPTOR = 14  # .NET CLR runtime header

_MACHINE_NAMES = {
    IMAGE_FILE_MACHINE_I386: "x86",
    IMAGE_FILE_MACHINE_AMD64: "x86-64",
    IMAGE_FILE_MACHINE_ARM64: "ARM64",
}

_MAX_SECTIONS = 96
_MAX_IMPORTS = 512
_MAX_DLL_NAME = 260

PE_MAGIC = b"MZ"


def looks_like_pe(data: bytes) -> bool:
    return data[:2] == PE_MAGIC


@dataclass
class PeInfo:
    machine: str = "unknown"
    is_64_bit: bool = False
    is_dll: bool = False
    is_dotnet: bool = False
    signed: bool = False
    dynamic_base: bool = False
    nx_compat: bool = False
    guard_cf: bool = False
    force_integrity: bool = False
    high_entropy_va: bool = False
    has_relocations: bool = False
    no_seh: bool = False
    large_address_aware: bool = False
    subsystem: int = 0
    entry_point_rva: int = 0
    timestamp: int = 0
    sections: list[str] = field(default_factory=list)
    imported_dlls: list[str] = field(default_factory=list)
    has_debug_directory: bool = False
    has_load_config: bool = False
    certificate_table_bytes: int = 0


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ArtifactError("malformed_binary", "PE field runs past the end of the file")
    result: int = struct.unpack_from("<H", data, offset)[0]
    return result


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ArtifactError("malformed_binary", "PE field runs past the end of the file")
    result = struct.unpack_from("<I", data, offset)[0]
    return int(result)


def _cstring(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= len(data):
        raise ArtifactError("malformed_binary", "PE string offset is out of bounds")
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        raise ArtifactError("malformed_binary", "PE string is not terminated within bounds")
    return data[offset:end].decode("ascii", errors="strict")


@dataclass(frozen=True)
class _Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


def _rva_to_offset(sections: list[_Section], rva: int) -> int:
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + span:
            return section.raw_offset + (rva - section.virtual_address)
    raise ArtifactError("malformed_binary", f"RVA {rva:#x} is outside every section")


def _parse_imports(
    data: bytes, sections: list[_Section], import_rva: int, delay: bool
) -> list[str]:
    names: list[str] = []
    if import_rva == 0:
        return names
    entry_size = 20 if delay else 20
    cursor = _rva_to_offset(sections, import_rva)
    for _ in range(_MAX_IMPORTS):
        if cursor + entry_size > len(data):
            raise ArtifactError("malformed_binary", "import descriptor runs past the file")
        fields = struct.unpack_from("<IIIII", data, cursor)
        # OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
        name_rva = fields[3]
        if name_rva == 0 and fields == (0, 0, 0, 0, 0):
            break
        if name_rva == 0:
            raise ArtifactError("malformed_binary", "import descriptor has no DLL name")
        name_offset = _rva_to_offset(sections, name_rva)
        names.append(_cstring(data, name_offset, _MAX_DLL_NAME))
        cursor += entry_size
    return names


def parse_pe(data: bytes) -> PeInfo:
    """Parse a PE32/PE32+ image from bytes. Raises ArtifactError if malformed."""
    if not looks_like_pe(data):
        raise ArtifactError("malformed_binary", "not a PE file (missing MZ signature)")
    if len(data) < 64:
        raise ArtifactError("malformed_binary", "DOS header is truncated")
    pe_offset = _u32(data, 0x3C)
    if pe_offset + 24 > len(data):
        raise ArtifactError("malformed_binary", "PE header offset is out of bounds")
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ArtifactError("malformed_binary", "PE signature is missing")

    coff = pe_offset + 4
    machine, num_sections, timestamp, _symtab, _nsyms, opt_size, characteristics = (
        struct.unpack_from("<HHIIIHH", data, coff)
    )
    if num_sections < 1 or num_sections > _MAX_SECTIONS:
        raise ArtifactError("malformed_binary", "section count is implausible")
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 28:
        raise ArtifactError("malformed_binary", "optional header is out of bounds or too small")
    magic = _u16(data, opt)
    is_64 = magic == 0x20B
    if magic not in (0x10B, 0x20B):
        raise ArtifactError("malformed_binary", "optional header magic is neither PE32 nor PE32+")

    if is_64:
        entry_point = _u32(data, opt + 16)
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        subsystem_off, dll_chars_off, num_dirs_off = opt + 68, opt + 70, opt + 108
        dirs_off = opt + 112
    else:
        entry_point = _u32(data, opt + 16)
        image_base = _u32(data, opt + 28)
        subsystem_off, dll_chars_off, num_dirs_off = opt + 68, opt + 70, opt + 92
        dirs_off = opt + 96
    del image_base
    subsystem = _u16(data, subsystem_off)
    dll_chars = _u16(data, dll_chars_off)
    num_dirs = _u32(data, num_dirs_off)

    sections: list[_Section] = []
    section_table = opt + opt_size
    for index in range(num_sections):
        base = section_table + index * 40
        if base + 40 > len(data):
            raise ArtifactError("malformed_binary", "section table runs past the file")
        raw_name = data[base : base + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, base + 8)
        sections.append(_Section(name, vaddr, vsize, raw_ptr, raw_size))

    def directory(index: int) -> tuple[int, int]:
        if index >= num_dirs:
            return (0, 0)
        off = dirs_off + index * 8
        if off + 8 > opt + opt_size:
            return (0, 0)
        return (_u32(data, off), _u32(data, off + 4))

    cert_rva, cert_size = directory(DIR_SECURITY)
    com_rva, _com_size = directory(DIR_COM_DESCRIPTOR)
    debug_rva, debug_size = directory(DIR_DEBUG)
    loadcfg_rva, loadcfg_size = directory(DIR_LOAD_CONFIG)
    import_rva, _ = directory(DIR_IMPORT)
    delay_rva, _ = directory(DIR_DELAY_IMPORT)

    imports: list[str] = []
    for rva, delay in ((import_rva, False), (delay_rva, True)):
        if rva:
            try:
                imports.extend(_parse_imports(data, sections, rva, delay))
            except (ArtifactError, UnicodeDecodeError):
                imports.append("<unparseable import table>")
                break

    relocs_stripped = bool(characteristics & IMAGE_FILE_RELOCS_STRIPPED)
    return PeInfo(
        machine=_MACHINE_NAMES.get(machine, f"machine-{machine:#06x}"),
        is_64_bit=is_64,
        is_dll=bool(characteristics & IMAGE_FILE_DLL),
        is_dotnet=com_rva != 0,
        signed=cert_size > 0 and cert_rva != 0,
        dynamic_base=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        nx_compat=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        guard_cf=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF),
        force_integrity=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY),
        high_entropy_va=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
        has_relocations=not relocs_stripped,
        no_seh=bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NO_SEH),
        large_address_aware=bool(characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE),
        subsystem=subsystem,
        entry_point_rva=entry_point,
        timestamp=timestamp,
        sections=[section.name for section in sections],
        imported_dlls=sorted(set(imports)),
        has_debug_directory=debug_rva != 0 and debug_size > 0,
        has_load_config=loadcfg_rva != 0 and loadcfg_size > 0,
        certificate_table_bytes=cert_size,
    )


def analyse_pe(info: PeInfo, filename: str) -> list[RawFinding]:
    location = f"pe:{filename}"
    findings: list[RawFinding] = []

    if not info.signed:
        findings.append(
            RawFinding(
                title="Windows binary has no Authenticode signature",
                category="windows_unsigned",
                severity="medium",
                confidence="high",
                affected_location=location,
                description=(
                    "The PE security directory is empty, so there is no embedded "
                    "Authenticode signature. Windows cannot verify the publisher or "
                    "that the file is unchanged since signing."
                ),
                cwe_ids=["CWE-347"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="IMAGE_DIRECTORY_ENTRY_SECURITY size = 0",
            )
        )
    else:
        findings.append(
            RawFinding(
                title="Windows binary carries an Authenticode signature",
                category="windows_signed",
                severity="info",
                confidence="high",
                affected_location=location,
                description=(
                    f"A certificate table of {info.certificate_table_bytes} bytes is "
                    "present. Presence alone does not prove the signer is trusted; "
                    "chain validation happens on Windows, not here."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence=f"certificate table {info.certificate_table_bytes} bytes",
            )
        )

    missing: list[str] = []
    if not info.dynamic_base or not info.has_relocations:
        missing.append("ASLR (dynamic base / relocations)")
    if not info.nx_compat:
        missing.append("DEP/NX")
    if not info.guard_cf:
        missing.append("Control Flow Guard")
    if missing:
        findings.append(
            RawFinding(
                title="Windows binary hardening is incomplete",
                category="windows_binary_hardening",
                severity="medium",
                confidence="high",
                affected_location=location,
                description=(
                    "The PE declares none of: " + ", ".join(missing) + ". Memory-"
                    "corruption flaws are cheaper to exploit without these mitigations."
                ),
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence=(
                    f"dynamic_base={info.dynamic_base} nx={info.nx_compat} cfg={info.guard_cf}"
                ),
            )
        )

    if not info.is_64_bit and not info.large_address_aware:
        findings.append(
            RawFinding(
                title="32-bit binary is not large-address aware",
                category="windows_binary_hardening_32bit",
                severity="low",
                confidence="high",
                affected_location=location,
                description=(
                    "A 32-bit image without IMAGE_FILE_LARGE_ADDRESS_AWARE is limited "
                    "to 2 GB of user address space even on a 64-bit Windows."
                ),
                cwe_ids=["CWE-693"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="machine=x86, large_address_aware=false",
            )
        )

    if info.is_dotnet:
        findings.append(
            RawFinding(
                title=".NET assembly (CLR header present)",
                category="windows_dotnet",
                severity="info",
                confidence="high",
                affected_location=location,
                description=(
                    "The COM descriptor directory is populated, so this is a .NET "
                    "assembly. .NET configuration (App.config / runtime switches) and "
                    "IL review are separate checks and were not performed here."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR present",
            )
        )

    if info.has_debug_directory:
        findings.append(
            RawFinding(
                title="Debug directory is present in the shipped binary",
                category="windows_debug_info",
                severity="low",
                confidence="medium",
                affected_location=location,
                description=(
                    "A debug directory normally embeds the PDB path and build-server "
                    "folder names. Confirm no source paths or secrets were baked in."
                ),
                cwe_ids=["CWE-215"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="IMAGE_DIRECTORY_ENTRY_DEBUG present",
            )
        )

    return findings


def analyse_pe_bytes(data: bytes, filename: str) -> tuple[PeInfo, list[RawFinding]]:
    info = parse_pe(data)
    return info, analyse_pe(info, filename)
