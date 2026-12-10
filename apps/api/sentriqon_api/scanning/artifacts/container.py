"""Safe handling of untrusted ZIP containers (APK/IPA).

An uploaded package is hostile input. Nothing here extracts to disk: members are
read into memory under explicit caps, and the central directory is validated
before a single byte is decompressed. This is the "artifact isolation" control
for Phase 4: no execution, no path traversal, no decompression bombs.

Spec refs: §5.4, §5.5, §9.4, §12.2.
"""

from __future__ import annotations

import io
import stat
import zipfile
from dataclasses import dataclass

#: A package is a ZIP file; these are the only accepted leading bytes.
ZIP_MAGIC = b"PK\x03\x04"

DEFAULT_MAX_ENTRIES = 20_000
DEFAULT_MAX_TOTAL_UNCOMPRESSED = 1024 * 1024 * 1024
DEFAULT_MAX_RATIO = 200.0
DEFAULT_MAX_MEMBER_BYTES = 32 * 1024 * 1024


class ArtifactError(Exception):
    """A package is malformed or unsafe to parse."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Limits:
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_total_uncompressed: int = DEFAULT_MAX_TOTAL_UNCOMPRESSED
    max_ratio: float = DEFAULT_MAX_RATIO
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES


def looks_like_zip(data: bytes) -> bool:
    return data[:4] == ZIP_MAGIC


def _name_is_unsafe(name: str) -> bool:
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or normalised.startswith("../"):
        return True
    if any(part == ".." for part in normalised.split("/")):
        return True
    # Absolute Windows paths ("C:/...") and drive tricks.
    return len(normalised) > 1 and normalised[1] == ":"


def inspect_container(data: bytes, limits: Limits | None = None) -> list[str]:
    """Validate the central directory; return member names. Never decompresses.

    Raises :class:`ArtifactError` with a stable code so the API can answer with
    problem details instead of a stack trace.
    """
    caps = limits or Limits()
    if not looks_like_zip(data):
        raise ArtifactError("not_a_container", "artifact is not a ZIP-based package")

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
    except zipfile.BadZipFile as exc:
        raise ArtifactError("malformed_container", "package is not a readable ZIP") from exc

    if not infos:
        raise ArtifactError("empty_container", "package contains no entries")
    if len(infos) > caps.max_entries:
        raise ArtifactError(
            "too_many_entries", f"package has more than {caps.max_entries} entries"
        )

    total_uncompressed = 0
    total_compressed = 0
    names: list[str] = []
    for info in infos:
        if _name_is_unsafe(info.filename):
            raise ArtifactError("unsafe_path", f"package entry escapes its root: {info.filename}")
        if info.flag_bits & 0x1:
            raise ArtifactError("encrypted_entry", "encrypted package entries are not supported")
        mode = info.external_attr >> 16
        if mode and stat.S_ISLNK(mode):
            raise ArtifactError("symlink_entry", f"package contains a symlink: {info.filename}")
        total_uncompressed += info.file_size
        total_compressed += info.compress_size
        names.append(info.filename)

    if total_uncompressed > caps.max_total_uncompressed:
        raise ArtifactError(
            "decompression_too_large",
            f"package expands beyond {caps.max_total_uncompressed} bytes",
        )
    if total_compressed and total_uncompressed / total_compressed > caps.max_ratio:
        raise ArtifactError(
            "decompression_ratio", "package compression ratio looks like a bomb"
        )
    return names


def read_member(
    data: bytes, name: str, *, max_bytes: int = DEFAULT_MAX_MEMBER_BYTES
) -> bytes:
    """Read one member with a hard byte cap. Raises ``ArtifactError`` if absent."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        try:
            info = archive.getinfo(name)
        except KeyError as exc:
            raise ArtifactError("member_missing", f"package has no entry {name}") from exc
        if info.file_size > max_bytes:
            raise ArtifactError("member_too_large", f"{name} exceeds {max_bytes} bytes")
        with archive.open(info) as handle:
            content = handle.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise ArtifactError("member_too_large", f"{name} exceeds {max_bytes} bytes")
    return content


def find_members(data: bytes, predicate: object) -> list[str]:
    """Return member names matching ``predicate(name)``."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return [info.filename for info in archive.infolist() if predicate(info.filename)]  # type: ignore[operator]
