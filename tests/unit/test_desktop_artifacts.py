"""Phase 5 static parsers: PE, MSI, MSIX, Mach-O, macOS .app bundle.

All fixtures are synthetic bytes built in memory. No real third-party binary
is analysed and nothing is executed.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import struct
import zipfile
from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.desktop_static import DesktopStaticAdapter
from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.artifacts.macho import analyse_macho_binary
from sentriqon_api.scanning.artifacts.macos_app import analyse_mac_app_bytes
from sentriqon_api.scanning.artifacts.msi import analyse_msi
from sentriqon_api.scanning.artifacts.pe import analyse_pe_bytes, parse_pe
from sentriqon_api.scanning.artifacts.windows_package import analyse_appx
from sentriqon_api.scanning.contracts import ArtifactRef, JobSpec
from sentriqon_api.scanning.egress import EgressGuard


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _categories(findings: list) -> set[str]:
    return {finding.category for finding in findings}


def _pe(
    *,
    signed: bool = False,
    dll_chars: int = 0,
    machine: int = 0x8664,
    is_dll: bool = False,
    dotnet: bool = False,
    imports: tuple[str, ...] = (),
) -> bytes:
    """Build a minimal PE32+ image: DOS header, section table, import data."""
    data = bytearray(b"\x00" * 4096)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    pe_off = 0x80
    data[pe_off : pe_off + 4] = b"PE\x00\x00"
    characteristics = 0x0022 | (0x2000 if is_dll else 0)
    if machine == 0x8664:
        characteristics |= 0x0020  # large address aware
    struct.pack_into("<HHIIIHH", data, pe_off + 4, machine, 1, 0, 0, 0, 240, characteristics)
    opt = pe_off + 24
    struct.pack_into("<H", data, opt, 0x20B)  # PE32+
    struct.pack_into("<I", data, opt + 16, 0x1000)  # entry point
    struct.pack_into("<H", data, opt + 68, 3)  # subsystem console
    struct.pack_into("<H", data, opt + 70, dll_chars)
    struct.pack_into("<I", data, opt + 108, 16)  # number of dirs
    dirs = opt + 112

    def set_dir(index: int, rva: int, size: int) -> None:
        struct.pack_into("<II", data, dirs + index * 8, rva, size)

    if signed:
        set_dir(4, 0x2000, 128)  # security directory (file offset style)
    if dotnet:
        set_dir(14, 0x2008, 72)

    # One section: .text at RVA 0x1000, raw at 0x200.
    section_table = opt + 240
    data[section_table : section_table + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", data, section_table + 8, 0x1000, 0x1000, 0xE00, 0x200)

    # Import descriptors at RVA 0x1010 (file offset 0x210).
    if imports:
        set_dir(1, 0x1010, 20 * (len(imports) + 1))
        cursor = 0x210
        name_cursor = 0x210 + 20 * (len(imports) + 1) + 16
        for dll in imports:
            struct.pack_into("<IIIII", data, cursor, 0, 0, 0, 0x1000 + (name_cursor - 0x200), 0)
            encoded = dll.encode() + b"\x00"
            data[name_cursor : name_cursor + len(encoded)] = encoded
            name_cursor += len(encoded) + 1
            cursor += 20

    return bytes(data)


def test_parse_pe_unsigned_unhardened() -> None:
    info = parse_pe(_pe())
    assert info.machine == "x86-64"
    assert info.is_64_bit is True
    assert info.signed is False
    assert info.dynamic_base is False
    assert info.nx_compat is False

    _info, findings = analyse_pe_bytes(_pe(), "app.exe")
    categories = _categories(findings)
    assert "windows_unsigned" in categories
    assert "windows_binary_hardening" in categories


def test_parse_pe_hardened_signed_dotnet() -> None:
    dll_chars = 0x0040 | 0x0100 | 0x4000 | 0x0020  # ASLR, NX, CFG, high entropy
    info, findings = analyse_pe_bytes(
        _pe(signed=True, dll_chars=dll_chars, dotnet=True, imports=("KERNEL32.dll", "USER32.dll")),
        " hardened.dll".strip(),
    )
    assert info.signed is True
    assert info.is_dotnet is True
    assert info.dynamic_base is True and info.nx_compat is True and info.guard_cf is True
    assert info.imported_dlls == ["KERNEL32.dll", "USER32.dll"]

    categories = _categories(findings)
    assert "windows_signed" in categories
    assert "windows_dotnet" in categories
    assert "windows_binary_hardening" not in categories


def test_pe_rejects_a_non_pe_file() -> None:
    with pytest.raises(ArtifactError) as excinfo:
        parse_pe(b"not a pe file at all" + b"\x00" * 100)
    assert excinfo.value.code == "malformed_binary"


def test_pe_rejects_a_truncated_header() -> None:
    with pytest.raises(ArtifactError):
        parse_pe(b"MZ" + b"\x00" * 10)


# --------------------------------------------------------------------------- #
# MSI (OLE2/CFB)
# --------------------------------------------------------------------------- #


def _summary_stream(author: str, creating: str) -> bytes:
    """Build a SummaryInformation property set with two string props."""

    def prop(pid: int, value: str) -> tuple[int, bytes]:
        encoded = value.encode("utf-16-le") + b"\x00\x00"
        raw = struct.pack("<HHI", 30, 0, len(encoded) // 2) + encoded
        return pid, raw

    entries = [prop(4, author), prop(18, creating)]
    header = bytearray(48)
    struct.pack_into("<HHHH", header, 0, 0xFFFE, 0, 0, 0)
    struct.pack_into("<I", header, 24, len(entries))
    struct.pack_into("<I", header, 44, 48)
    offset = 48 + 8 * len(entries)
    body = bytearray()
    for pid, raw in entries:
        body.extend(struct.pack("<II", pid, offset))
        offset += len(raw)
    for _pid, raw in entries:
        body.extend(raw)
    return bytes(header) + bytes(body)


def _msi(streams: dict[str, bytes]) -> bytes:
    """Build a tiny OLE2 file: header, one FAT sector and one directory sector.

    Streams here are stored through the regular FAT chain (all >= cutoff is
    simulated by the `small` flag in the directory entries written by tests
    that need the mini chain). For the unit fixtures every stream is written
    as a regular chain; the parser does not care which chain a stream uses
    when the entry's declared size is above the mini cutoff.
    """
    sector_size = 512
    names = list(streams)
    # Root entry + one entry per stream.
    entries = []
    root = bytearray(128)
    root[66] = 5
    struct.pack_into("<H", root, 64, 2)
    root[0:2] = "R\x00".encode("utf-16-le")[:2]
    entries.append(bytes(root))
    # We write streams sequentially after the directory sector.
    sector_cursor = 2  # sector 0 = FAT, sector 1 = directory
    placements: list[tuple[int, int]] = []
    fat = [0xFFFFFFFD, 0xFFFFFFFE]  # FAT, directory(end)
    data_sectors: list[bytes] = []
    for name in names:
        content = streams[name]
        first = sector_cursor
        chunk_count = max(1, (len(content) + sector_size - 1) // sector_size)
        for i in range(chunk_count):
            chunk = content[i * sector_size : (i + 1) * sector_size]
            data_sectors.append(chunk.ljust(sector_size, b"\x00"))
            if i + 1 < chunk_count:
                fat.append(sector_cursor + 1)
            else:
                fat.append(0xFFFFFFFE)
            sector_cursor += 1
        placements.append((first, len(content)))
    # Directory entries.
    for (name, _content), (first, size) in zip(streams.items(), placements, strict=True):
        entry = bytearray(128)
        encoded = name.encode("utf-16-le") + b"\x00\x00"
        entry[: len(encoded)] = encoded
        struct.pack_into("<H", entry, 64, len(encoded))
        entry[66] = 2
        struct.pack_into("<I", entry, 116, first)
        struct.pack_into("<Q", entry, 120, size)
        entries.append(bytes(entry))
    directory = b"".join(entries).ljust(sector_size, b"\x00")
    fat_sector = bytearray(sector_size)
    for i, value in enumerate(fat):
        struct.pack_into("<I", fat_sector, i * 4, value)
    for i in range(len(fat), sector_size // 4):
        struct.pack_into("<I", fat_sector, i * 4, 0xFFFFFFFF)

    header = bytearray(512)
    header[:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<H", header, 24, 0x003E)  # minor/dll version
    struct.pack_into("<H", header, 26, 3)  # version 3 -> 512-byte sectors
    struct.pack_into("<H", header, 28, 0xFFFE)  # byte order
    struct.pack_into("<H", header, 30, 9)  # sector shift 512
    struct.pack_into("<H", header, 32, 6)  # mini sector shift 64
    struct.pack_into("<I", header, 40, 1)  # num directory sectors (v3: 0 unused)
    struct.pack_into("<I", header, 48, 1)  # first directory sector
    struct.pack_into("<I", header, 56, 4096)  # mini stream cutoff
    struct.pack_into("<I", header, 60, 0xFFFFFFFE)  # first miniFAT sector
    struct.pack_into("<I", header, 64, 0)  # num miniFAT sectors
    struct.pack_into("<I", header, 68, 0xFFFFFFFE)  # first DIFAT sector
    struct.pack_into("<I", header, 72, 0)  # num DIFAT sectors
    struct.pack_into("<I", header, 76, 0)  # DIFAT[0] = FAT sector 0
    for i in range(1, 109):
        struct.pack_into("<I", header, 76 + i * 4, 0xFFFFFFFF)
    return bytes(header) + bytes(fat_sector) + directory + b"".join(data_sectors)


def test_analyse_msi_reports_unsigned_and_metadata() -> None:
    data = _msi(
        {
            "\x05SummaryInformation": _summary_stream("Acme", "WiX Toolset"),
            "CustomAction_data": b"x" * 5120,
        }
    )
    info, findings = analyse_msi(data, "setup.msi")
    assert info.signed is False
    assert info.author == "Acme"
    assert info.creating_application == "WiX Toolset"
    categories = _categories(findings)
    assert "windows_msi_unsigned" in categories
    assert "windows_msi_metadata" in categories


def test_analyse_msi_detects_certificate_stream() -> None:
    data = _msi(
        {
            "\x05DigitalCertificate": b"\x00" * 64,
            "\x05SummaryInformation": _summary_stream("Acme", "WiX"),
        }
    )
    info, findings = analyse_msi(data, "signed.msi")
    assert info.signed is True
    assert "windows_msi_signed" in _categories(findings)


def test_msi_rejects_a_non_msi_file() -> None:
    with pytest.raises(ArtifactError) as excinfo:
        analyse_msi(b"PLAIN TEXT" * 80, "notes.msi")
    assert excinfo.value.code == "malformed_binary"


# --------------------------------------------------------------------------- #
# MSIX / APPX
# --------------------------------------------------------------------------- #

_APPX_MANIFEST = b"""<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.Lab" Publisher="CN=Lab" Version="1.2.0.0" />
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop"
        MinVersion="10.0.17763.0" MaxVersionTested="10.0.19041.0" />
  </Dependencies>
  <Capabilities>
    <Capability Name="runFullTrust" /><Capability Name="internetClient" />
  </Capabilities>
  <Applications>
    <Application Id="Lab" Executable="Lab.exe"
        EntryPoint="Windows.FullTrustApplication" />
  </Applications>
</Package>
"""


def _appx() -> bytes:
    return _zip({"AppxManifest.xml": _APPX_MANIFEST, "Lab.exe": b"MZ"})


def test_analyse_appx_reports_full_trust() -> None:
    report = analyse_appx(_appx(), "Lab.msix")
    assert report.manifest.identity_name == "Contoso.Lab"
    assert report.manifest.run_full_trust is True
    categories = _categories(list(report.findings))
    assert "windows_appx_fulltrust" in categories
    assert "windows_appx_capabilities" in categories


def test_appx_refuses_dtd_manifest() -> None:
    hostile = _zip(
        {
            "AppxManifest.xml": b'<?xml version="1.0"?><!DOCTYPE Package [<!ENTITY x "y">]>'
            b'<Package><Identity Name="Evil" /></Package>'
        }
    )
    with pytest.raises(ArtifactError) as excinfo:
        analyse_appx(hostile, "evil.msix")
    assert excinfo.value.code == "unsafe_manifest"


# --------------------------------------------------------------------------- #
# Mach-O standalone
# --------------------------------------------------------------------------- #


def _macho(*, pie: bool, encrypted: bool = False, with_signature: bool = False) -> bytes:
    flags = 0x200000 if pie else 0
    commands = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1 if encrypted else 0, 0)
    if with_signature:
        commands += struct.pack("<IIII", 0x1D, 16, 0x2000, 64)
    header = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,
        0x0100000C,
        3,
        2,
        2 if with_signature else 1,
        len(commands),
        flags,
        0,
    )
    return header + commands + b"\x00" * 128


def test_macho_unsigned_non_pie() -> None:
    bundle, findings = analyse_macho_binary(_macho(pie=False), "tool")
    assert bundle.pie is False
    assert bundle.signed is False
    categories = _categories(findings)
    assert "macos_binary_hardening" in categories
    assert "macos_unsigned" in categories


def test_macho_signed_pie() -> None:
    _bundle, findings = analyse_macho_binary(_macho(pie=True, with_signature=True), "tool")
    categories = _categories(findings)
    assert "macos_binary_hardening" not in categories
    assert "macos_unsigned" not in categories


# --------------------------------------------------------------------------- #
# macOS .app bundle (zipped)
# --------------------------------------------------------------------------- #


def _mac_app(sandbox: bool) -> bytes:
    info = plistlib.dumps(
        {
            "CFBundleIdentifier": "com.example.lab",
            "CFBundleExecutable": "LabApp",
            "LSMinimumSystemVersion": "13.0",
        }
    )
    entitlements = plistlib.dumps({"com.apple.security.app-sandbox": sandbox})
    macho = _macho(pie=True, with_signature=True)
    return _zip(
        {
            "LabApp.app/Contents/Info.plist": info,
            "LabApp.app/Contents/MacOS/LabApp": macho,
            "LabApp.app/Contents/embedded.entitlements": entitlements,
        }
    )


def test_mac_app_reports_sandbox_off() -> None:
    report = analyse_mac_app_bytes(_mac_app(sandbox=False))
    assert report.app.bundle_id == "com.example.lab"
    assert report.app.sandbox_entitlement is False
    assert report.app.macho_pie is True
    assert "macos_app_sandbox" in _categories(list(report.findings))


def test_mac_app_quiet_when_sandboxed() -> None:
    report = analyse_mac_app_bytes(_mac_app(sandbox=True))
    categories = _categories(list(report.findings))
    assert "macos_app_sandbox" not in categories
    assert "macos_binary_hardening" not in categories


# --------------------------------------------------------------------------- #
# Adapter
# --------------------------------------------------------------------------- #


def _write(tmp_path: Path, name: str, kind: str, data: bytes) -> ArtifactRef:
    path = tmp_path / name
    path.write_bytes(data)
    return ArtifactRef(
        id=f"art_{name}",
        kind=kind,
        filename=name,
        sha256=hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        media_type="application/octet-stream",
        path=str(path),
    )


def _job(artifacts: tuple[ArtifactRef, ...]) -> JobSpec:
    return JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="artifact_static",
        environment="lab",
        hosts=(),
        url_prefixes=(),
        ports=(),
        allowed_test_categories=(),
        max_requests_per_second=1,
        max_concurrency=1,
        max_duration_seconds=300,
        artifacts=artifacts,
    )


def _guard() -> EgressGuard:
    return EgressGuard(allowed_hosts=frozenset(), url_prefixes=(), allowed_ports=frozenset())


def test_adapter_refuses_an_empty_job() -> None:
    with pytest.raises(ValueError, match="at least one uploaded artifact"):
        DesktopStaticAdapter().validate_config(_job(()))


def test_adapter_reports_tampered_and_missing(tmp_path: Path) -> None:
    ref = _write(tmp_path, "app.exe", "exe", _pe())
    tampered = ArtifactRef(
        id=ref.id,
        kind=ref.kind,
        filename=ref.filename,
        sha256="0" * 64,
        size_bytes=ref.size_bytes,
        media_type=ref.media_type,
        path=ref.path,
    )
    findings = DesktopStaticAdapter().execute(_job((tampered,)), _guard())
    assert [finding.category for finding in findings] == ["artifact_tampered"]

    missing = _write(tmp_path, "gone.exe", "exe", _pe())
    Path(missing.path).unlink()
    findings = DesktopStaticAdapter().execute(_job((missing,)), _guard())
    assert [finding.category for finding in findings] == ["artifact_unavailable"]


def test_adapter_analyses_pe_msi_and_macho(tmp_path: Path) -> None:
    exe = _write(tmp_path, "app.exe", "exe", _pe())
    msi = _write(
        tmp_path,
        "setup.msi",
        "msi",
        _msi({"\x05SummaryInformation": _summary_stream("Acme", "WiX")}),
    )
    macho = _write(tmp_path, "tool", "macho", _macho(pie=True, with_signature=True))

    findings = DesktopStaticAdapter().execute(_job((exe, msi, macho)), _guard())
    categories = _categories(findings)
    assert "windows_unsigned" in categories
    assert "windows_msi_unsigned" in categories
    assert "artifact_inventory" in categories


def test_adapter_health_reports_external_tools() -> None:
    health = DesktopStaticAdapter().health()
    assert health.available is True
    assert "in-process static parser" in health.detail
