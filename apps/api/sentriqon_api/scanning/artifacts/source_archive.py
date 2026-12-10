"""Safe, offline source-archive reading used by the supply-chain adapter.

An uploaded source archive is hostile input. Nothing here extracts to disk,
executes build scripts, installs packages, or follows links. Members are
read into memory under explicit caps, exactly like the ZIP container guard
used for mobile and desktop artifacts.
"""

from __future__ import annotations

import io
import stat
import tarfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass

from sentriqon_api.scanning.artifacts.container import ArtifactError

MAX_MEMBERS = 10_000
MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_TEXT_CHARS = 200_000


@dataclass(frozen=True)
class SourceMember:
    name: str
    data: bytes


def _name_is_unsafe(name: str) -> bool:
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or normalised.startswith("../"):
        return True
    if any(part == ".." for part in normalised.split("/")):
        return True
    return len(normalised) > 1 and normalised[1] == ":"


def _check_names(names: list[str]) -> None:
    if not names:
        raise ArtifactError("empty_source_archive", "source archive contains no entries")
    if len(names) > MAX_MEMBERS:
        raise ArtifactError("too_many_entries", f"source archive has over {MAX_MEMBERS} entries")
    for name in names:
        if _name_is_unsafe(name):
            raise ArtifactError("unsafe_path", f"source archive entry escapes its root: {name}")


def read_source_archive(data: bytes) -> tuple[SourceMember, ...]:
    """Read a ZIP or plain/gzip tar source archive into memory.

    Only regular files are returned. Links, devices, and special files are
    refused rather than followed. The archive is never extracted to disk.
    """
    if data[:4] == b"PK\x03\x04":
        return _read_zip(data)
    return _read_tar(data)


def _collect(
    items: list[tuple[str, int, bool]], read: Callable[[str], bytes]
) -> tuple[SourceMember, ...]:
    _check_names([name for name, _, _ in items])
    members: list[SourceMember] = []
    total = 0
    for name, size, is_link in items:
        if is_link:
            raise ArtifactError("symlink_entry", f"source archive contains a link: {name}")
        if size > MAX_MEMBER_BYTES:
            raise ArtifactError("member_too_large", f"{name} exceeds {MAX_MEMBER_BYTES} bytes")
        total += size
        if total > MAX_TOTAL_BYTES:
            raise ArtifactError("archive_too_large", "source archive expands beyond its limit")
        content = read(name)
        if len(content) > MAX_MEMBER_BYTES:
            raise ArtifactError("member_too_large", f"{name} exceeds {MAX_MEMBER_BYTES} bytes")
        members.append(SourceMember(name, content))
    return tuple(members)


def _read_zip(data: bytes) -> tuple[SourceMember, ...]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ArtifactError(
            "malformed_source_archive", "source archive is not a readable ZIP"
        ) from exc
    with archive:
        infos = [i for i in archive.infolist() if not i.filename.endswith("/")]
        items = [
            (
                i.filename,
                i.file_size,
                bool(i.external_attr >> 16) and stat.S_ISLNK(i.external_attr >> 16),
            )
            for i in infos
        ]
        return _collect(items, lambda n: archive.read(n))


def _read_tar(data: bytes) -> tuple[SourceMember, ...]:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise ArtifactError(
            "malformed_source_archive", "source archive is not a readable ZIP or tar"
        ) from exc
    with archive:
        infos = [m for m in archive.getmembers() if m.isfile()]

        def read(name: str) -> bytes:
            member = next(m for m in infos if m.name == name)
            handle = archive.extractfile(member)
            if handle is None:
                return b""
            with handle:
                return handle.read(MAX_MEMBER_BYTES + 1)

        return _collect([(m.name, m.size, False) for m in infos], read)


def member_text(member: SourceMember) -> str | None:
    try:
        text = member.data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        return None
    return text[:MAX_TEXT_CHARS]
