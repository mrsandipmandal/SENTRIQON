"""Artifact intake and retrieval (spec §5.4, §5.5, §12.2).

The control plane accepts a package, validates its container shape, stores the
bytes unchanged and records the hash. It never parses the manifest and never
executes anything: analysis belongs to a worker adapter.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.config import load_settings
from sentriqon_api.db.models import Artifact
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.scanning.artifacts.container import (
    ArtifactError,
    inspect_container,
    looks_like_zip,
)
from sentriqon_api.scanning.cloud import parse_sbom

_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_KIND_SUFFIX = {
    "apk": ".apk",
    "ipa": ".ipa",
    "exe": ".exe",
    "dll": ".dll",
    "msi": ".msi",
    "msix": ".msix",
    "appx": ".appx",
    "macho": ".macho",
    "macapp": ".zip",
    "dmg": ".dmg",
    "pkg": ".pkg",
    "source": ".zip",
    "sbom": ".json",
    "image": ".tar",
    "threat-feed": ".json",
}
_MEDIA_TYPES = {
    "apk": "application/vnd.android.package-archive",
    "ipa": "application/octet-stream",
    "exe": "application/vnd.microsoft.portable-executable",
    "dll": "application/vnd.microsoft.portable-executable",
    "msi": "application/x-msi",
    "msix": "application/vnd.msix",
    "appx": "application/vnd.ms-appx.archive",
    "macho": "application/x-mach-binary",
    "macapp": "application/zip",
    "dmg": "application/octet-stream",
    "pkg": "application/octet-stream",
    "source": "application/zip",
    "sbom": "application/json",
    "image": "application/x-tar",
    "threat-feed": "application/json",
}
#: Mobile (Phase 4), desktop (Phase 5), supply-chain (Phase 7), threat (Phase 8) kinds (§22).
KNOWN_KINDS = frozenset(_KIND_SUFFIX)


@dataclass(frozen=True)
class StoredArtifact:
    artifact: Artifact
    created: bool


def detect_kind(names: list[str], declared: str | None, data: bytes = b"") -> str:
    """Classify by structure, not by filename or client-supplied type.

    ZIP-based kinds are decided from member names. Raw binary kinds (PE, MSI,
    Mach-O) are decided from their magic bytes, because a bare EXE/DLL/MSI or
    Mach-O file is not a container at all.
    """
    from sentriqon_api.scanning.artifacts.macho import parse_machobundle  # noqa: PLC0415
    from sentriqon_api.scanning.artifacts.msi import looks_like_msi
    from sentriqon_api.scanning.artifacts.pe import looks_like_pe

    has_manifest = "AndroidManifest.xml" in names
    has_apple_bundle = any(
        name.startswith("Payload/") and ".app/Info.plist" in name for name in names
    )
    has_appx_manifest = "AppxManifest.xml" in names
    has_mac_bundle = any(name.endswith(".app/Contents/Info.plist") for name in names)
    has_macho_member = any(
        name.endswith(".app/Contents/MacOS/") or "/MacOS/" in name for name in names
    )
    if has_manifest:
        return "apk"
    if has_apple_bundle:
        return "ipa"
    if has_mac_bundle and has_macho_member:
        return "macapp"
    if has_mac_bundle:
        return "macapp"
    if has_appx_manifest:
        # Declared kind may refine MSIX vs APPX (same container); default msix.
        return declared if declared in {"msix", "appx"} else "msix"
    if names and declared == "source":
        return "source"
    if _looks_like_sbom(data):
        return "sbom"
    if _looks_like_image_tar(data):
        return "image"
    if declared == "threat-feed" and _looks_like_threat_feed(data):
        return "threat-feed"
    if looks_like_pe(data):
        return declared if declared in {"exe", "dll"} else "exe"
    if looks_like_msi(data):
        return "msi"
    if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        try:
            parse_machobundle(data)
        except Exception:  # noqa: BLE001 - detection must not crash intake
            return "macho"
        return "macho"
    raise PolicyViolation(
        "unsupported_artifact",
        "package is not a supported APK, IPA, EXE/DLL, MSI, MSIX/APPX, "
        "macOS app bundle, Mach-O binary, source archive, SBOM, image tar or threat file",
        status_code=415,
    )


def _looks_like_sbom(data: bytes) -> bool:
    try:
        parse_sbom(data)
        return True
    except Exception:  # noqa: BLE001 - detection must not crash intake
        return False


def _looks_like_threat_feed(data: bytes) -> bool:
    try:
        from sentriqon_api.scanning.threat_feed import parse_threat_feed  # noqa: PLC0415

        parse_threat_feed(data)
        return True
    except Exception:  # noqa: BLE001 - detection must not crash intake
        return False


def _looks_like_image_tar(data: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            names = {m.name for m in archive.getmembers() if m.isfile()}
    except (tarfile.TarError, OSError, EOFError):
        return False
    return "manifest.json" in names and any(n.endswith(".json") and "config" in n for n in names)


def _artifacts_root() -> Path:
    return Path(load_settings().artifacts_dir).resolve()


def _tenant_dir(root: Path, tenant_id: str) -> Path:
    if not _SAFE_SEGMENT.match(tenant_id):
        raise PolicyViolation("invalid_tenant", "tenant id is not path-safe", status_code=400)
    directory = root / tenant_id
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _write_atomically(path: Path, data: bytes) -> None:
    temporary = path.with_name(path.name + ".part")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)


def ingest_artifact(
    session: Session,
    *,
    tenant_id: str,
    filename: str,
    data: bytes,
    target_id: str | None = None,
    declared_kind: str | None = None,
) -> StoredArtifact:
    """Store an uploaded package for ``tenant_id``; idempotent per content hash."""
    settings = load_settings()
    if not data:
        raise PolicyViolation("empty_artifact", "artifact is empty", status_code=400)
    if len(data) > settings.max_artifact_bytes:
        raise PolicyViolation(
            "artifact_too_large",
            f"artifact exceeds {settings.max_artifact_bytes} bytes",
            status_code=413,
        )
    is_zip = looks_like_zip(data)
    names: list[str] = []
    if is_zip:
        try:
            names = inspect_container(data)
        except ArtifactError as exc:
            raise PolicyViolation(exc.code, exc.detail, status_code=422) from exc
    try:
        kind = detect_kind(names, declared_kind, data)
    except ArtifactError as exc:
        raise PolicyViolation(exc.code, exc.detail, status_code=422) from exc

    if declared_kind is not None and declared_kind != kind:
        raise PolicyViolation(
            "artifact_kind_mismatch",
            f"declared kind {declared_kind!r} does not match package shape {kind!r}",
            status_code=422,
        )

    digest = hashlib.sha256(data).hexdigest()
    existing = session.scalar(
        select(Artifact).where(Artifact.tenant_id == tenant_id, Artifact.sha256 == digest)
    )
    if existing is not None:
        return StoredArtifact(existing, created=False)

    root = _artifacts_root()
    directory = _tenant_dir(root, tenant_id)
    path = directory / f"{digest}{_KIND_SUFFIX[kind]}"
    if not path.exists():
        _write_atomically(path, data)

    artifact = Artifact(
        tenant_id=tenant_id,
        target_id=target_id,
        filename=Path(filename).name[:255] or f"artifact{_KIND_SUFFIX[kind]}",
        kind=kind,
        media_type=_MEDIA_TYPES[kind],
        sha256=digest,
        size_bytes=len(data),
        storage_path=str(path.relative_to(root)),
        status="stored",
    )
    # Retention expiry from the tenant setting (§25.5; ADR-0018). None
    # keeps the artifact indefinitely, which is the lab default.
    try:
        from sentriqon_api.services.retention import retention_expiry_for  # noqa: PLC0415

        artifact.retention_expires_at = retention_expiry_for(
            session, tenant_id=tenant_id, created_at=artifact.created_at
        )
    except Exception:  # noqa: BLE001 - retention must never break intake
        artifact.retention_expires_at = None
    session.add(artifact)
    session.flush()
    return StoredArtifact(artifact, created=True)


def get_artifact(session: Session, *, tenant_id: str, artifact_id: str) -> Artifact:
    artifact = session.scalar(
        select(Artifact).where(Artifact.id == artifact_id, Artifact.tenant_id == tenant_id)
    )
    if artifact is None:
        raise NotFound("artifact not found")
    return artifact


def list_artifacts(session: Session, *, tenant_id: str) -> list[Artifact]:
    return list(
        session.scalars(
            select(Artifact)
            .where(Artifact.tenant_id == tenant_id)
            .order_by(Artifact.created_at.desc())
        )
    )


def read_artifact(artifact: Artifact) -> bytes:
    """Load stored bytes. Rejects a path that escapes the artifact root."""
    root = _artifacts_root()
    path = (root / artifact.storage_path).resolve()
    if root not in path.parents:
        raise PolicyViolation("invalid_storage_path", "artifact path escapes its root")
    if not path.is_file():
        raise NotFound("artifact bytes are no longer present")
    return path.read_bytes()
