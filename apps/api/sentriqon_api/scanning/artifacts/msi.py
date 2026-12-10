"""MSI (Windows Installer) package inspection: OLE2/CFB container (spec §5.6).

Static and offline. An MSI is an OLE2 compound file. We follow the standard
and mini FAT chains to list streams, read only the SummaryInformation stream
(author, creating application), and check for a digital certificate stream.
MSI table analysis is out of scope. Nothing is installed or executed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from sentriqon_api.scanning.artifacts.container import ArtifactError
from sentriqon_api.scanning.contracts import RawFinding

OLE2_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
_FREE = 0xFFFFFFFF
_END = 0xFFFFFFFE
_MINI_CUTOFF = 4096
_MAX_CHAIN = 100_000


def looks_like_msi(data: bytes) -> bool:
    return data[:8] == OLE2_MAGIC


@dataclass(frozen=True)
class MsiInfo:
    signed: bool
    author: str = ""
    creating_application: str = ""
    comments: str = ""
    stream_names: tuple[str, ...] = ()


def _u16(d: bytes, o: int) -> int:
    if o < 0 or o + 2 > len(d):
        raise ArtifactError("malformed_binary", "MSI field runs past the end of the file")
    result: int = struct.unpack_from("<H", d, o)[0]
    return result


def _u32(d: bytes, o: int) -> int:
    if o < 0 or o + 4 > len(d):
        raise ArtifactError("malformed_binary", "MSI field runs past the end of the file")
    result = struct.unpack_from("<I", d, o)[0]
    return int(result)


class _Cfb:
    def __init__(self, data: bytes) -> None:
        if not looks_like_msi(data):
            raise ArtifactError("malformed_binary", "not an MSI (missing OLE2 signature)")
        if len(data) < 512:
            raise ArtifactError("malformed_binary", "MSI header is truncated")
        self.data = data
        self.sector_size = 1 << _u16(data, 30)
        self.mini_size = 1 << _u16(data, 32)
        if self.sector_size not in (512, 4096) or self.mini_size not in (64, 512):
            raise ArtifactError("malformed_binary", "MSI sector size is implausible")
        self.first_dir = _u32(data, 48)
        self.mini_cutoff = _u32(data, 56)
        self.first_minifat = _u32(data, 60)
        self.num_minifat = _u32(data, 64)
        self.first_difat = _u32(data, 68)
        self.num_difat = _u32(data, 72)
        self.fat = self._build_fat()
        self.minifat = self._build_minifat()
        self.mini_container = self._mini_container()

    def _sector(self, sid: int) -> bytes:
        base = 512 + sid * self.sector_size
        if base + self.sector_size > len(self.data):
            raise ArtifactError("malformed_binary", "MSI sector runs past the end of the file")
        return self.data[base : base + self.sector_size]

    def _build_fat(self) -> list[int]:
        fat: list[int] = []
        # DIFAT stored in header (offset 76, 109 entries).
        for i in range(109):
            v = _u32(self.data, 76 + i * 4)
            if v not in (_FREE, _END):
                fat.append(v)
        # Additional DIFAT sectors.
        sid = self.first_difat
        guard = 0
        while sid not in (_FREE, _END) and guard <= self.num_difat:
            guard += 1
            sector = self._sector(sid)
            for i in range(self.sector_size // 4 - 1):
                v = struct.unpack_from("<I", sector, i * 4)[0]
                if v not in (_FREE, _END):
                    fat.append(v)
            sid = struct.unpack_from("<I", sector, self.sector_size - 4)[0]

        # FAT is indexed by sector id; reconstruct by position.
        table: list[int] = []
        for fat_sid in fat:
            sector = self._sector(fat_sid)
            for i in range(self.sector_size // 4):
                table.append(struct.unpack_from("<I", sector, i * 4)[0])
        return table

    def _build_minifat(self) -> list[int]:
        table: list[int] = []
        sid = self.first_minifat
        guard = 0
        while sid not in (_FREE, _END) and guard <= self.num_minifat:
            guard += 1
            sector = self._sector(sid)
            for i in range(self.sector_size // 4):
                table.append(struct.unpack_from("<I", sector, i * 4)[0])
            # Next miniFAT sector is stored in the regular FAT.
            if sid >= len(self.fat):
                break
            sid = self.fat[sid]
        return table

    def _chain(self, start: int) -> bytes:
        out = bytearray()
        sid = start
        guard = 0
        while sid not in (_FREE, _END) and guard < _MAX_CHAIN:
            guard += 1
            if sid >= len(self.fat):
                raise ArtifactError("malformed_binary", "MSI FAT chain is out of bounds")
            out.extend(self._sector(sid))
            sid = self.fat[sid]
        return bytes(out)

    def _directory(self) -> bytes:
        return self._chain(self.first_dir)

    def _mini_container(self) -> bytes:
        directory = self._directory()
        if len(directory) < 128:
            return b""
        # Root entry (index 0): start sector at 116, size at 120.
        start = struct.unpack_from("<I", directory, 116)[0]
        size = struct.unpack_from("<Q", directory, 120)[0]
        if start in (_FREE, _END) or size == 0:
            return b""
        return self._chain(start)[:size]

    def _mini_chain(self, start: int, size: int) -> bytes:
        out = bytearray()
        sid = start
        guard = 0
        while sid not in (_FREE, _END) and len(out) < size and guard < _MAX_CHAIN:
            guard += 1
            if sid >= len(self.minifat):
                raise ArtifactError("malformed_binary", "MSI mini FAT chain is out of bounds")
            base = sid * self.mini_size
            if base + self.mini_size > len(self.mini_container):
                raise ArtifactError("malformed_binary", "MSI mini stream runs past its container")
            out.extend(self.mini_container[base : base + self.mini_size])
            sid = self.minifat[sid]
        return bytes(out[:size])

    def streams(self) -> tuple[list[str], dict[str, bytes]]:
        directory = self._directory()
        names: list[str] = []
        contents: dict[str, bytes] = {}
        for off in range(0, len(directory) - 127, 128):
            entry = directory[off : off + 128]
            name_len = _u16(entry, 64)
            obj_type = entry[66]
            if name_len < 2 or obj_type == 0:
                continue
            try:
                name = entry[: name_len - 2].decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            names.append(name)
            if obj_type != 2:
                continue
            start = struct.unpack_from("<I", entry, 116)[0]
            size = struct.unpack_from("<Q", entry, 120)[0]
            if size <= 0 or size > 16 * 1024 * 1024:
                continue
            try:
                if self.mini_cutoff and size < self.mini_cutoff and self.mini_container:
                    contents[name] = self._mini_chain(start, size)
                else:
                    contents[name] = self._chain(start)[:size]
            except ArtifactError:
                continue
        return names, contents


def _parse_summary(stream: bytes) -> dict[int, str]:
    """Read SummaryInformation string properties (PID -> value)."""
    if len(stream) < 48:
        return {}
    result: dict[int, str] = {}
    try:
        num_props = struct.unpack_from("<I", stream, 24)[0]
        list_off = 48
        for i in range(min(num_props, 64)):
            pid, offset = struct.unpack_from("<II", stream, list_off + i * 8)
            if offset + 8 > len(stream):
                continue
            vtype = struct.unpack_from("<H", stream, offset)[0]
            if vtype != 30:  # VT_LPWSTR
                continue
            strlen = struct.unpack_from("<I", stream, offset + 4)[0]
            raw = stream[offset + 8 : offset + 8 + strlen * 2]
            result[pid] = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    except (struct.error, IndexError):
        return result
    return result


def parse_msi(data: bytes) -> MsiInfo:
    cfb = _Cfb(data)
    names, contents = cfb.streams()
    signed = any(n.lower().lstrip("\x05") == "digitalcertificate" for n in names)
    props: dict[int, str] = {}
    for name, content in contents.items():
        if name.startswith("\x05") and "summary" in name.lower():
            props = _parse_summary(content)
            break
    return MsiInfo(
        signed=signed,
        author=props.get(4, ""),
        creating_application=props.get(18, ""),
        comments=props.get(13, ""),
        stream_names=tuple(sorted(set(names))),
    )


def analyse_msi(data: bytes, filename: str) -> tuple[MsiInfo, list[RawFinding]]:
    info = parse_msi(data)
    location = f"msi:{filename}"
    findings: list[RawFinding] = []
    if not info.signed:
        findings.append(
            RawFinding(
                title="MSI package has no digital certificate stream",
                category="windows_msi_unsigned",
                severity="medium",
                confidence="medium",
                affected_location=location,
                description=(
                    "The OLE2 container carries no DigitalCertificate stream, so the "
                    "package has no embedded Authenticode signature that Windows "
                    "Installer can verify before install."
                ),
                cwe_ids=["CWE-347"],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="no digital certificate stream",
            )
        )
    else:
        findings.append(
            RawFinding(
                title="MSI package carries a digital certificate stream",
                category="windows_msi_signed",
                severity="info",
                confidence="medium",
                affected_location=location,
                description=(
                    "A DigitalCertificate stream is present. Chain trust and "
                    "timestamp validity are checked by Windows at install time."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence="digital certificate stream present",
            )
        )
    if info.author or info.creating_application:
        findings.append(
            RawFinding(
                title="MSI summary information declares its author/tool",
                category="windows_msi_metadata",
                severity="info",
                confidence="high",
                affected_location=location,
                description=(
                    f"SummaryInformation: author={info.author!r} "
                    f"creating_application={info.creating_application!r}. "
                    "Declarations are not proof of origin."
                ),
                cwe_ids=[],
                standard_refs=["OWASP-WSTG-CONFIG-09"],
                evidence=f"{info.author} | {info.creating_application}",
            )
        )
    return info, findings
