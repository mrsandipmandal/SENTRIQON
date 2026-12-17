"""Plugin manifest signing check (spec §9.3, §26).

Bounded slice. A plugin manifest (see ``packages/common-schemas/plugin.json``)
may carry a ``signature`` field: a base64 Ed25519 signature over the
canonical JSON of the manifest without the signature itself. Verification
uses only the standard library plus the ``cryptography`` package when it
is installed; when it is not, verification reports ``unverifiable`` and
production must refuse. Lab runs without a signature still work; the
production gate (``require_signed_in_production``) refuses them.

This module never loads a plugin. It only answers one question: does
this manifest carry a valid signature from the trusted key?
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentriqon_api.config import load_settings


@dataclass(frozen=True)
class SignatureResult:
    status: str  # "valid" | "invalid" | "unsigned" | "unverifiable"
    detail: str = ""


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Canonical JSON of the manifest without the signature field."""
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_manifest_signature(
    manifest: dict[str, Any], *, trusted_public_key_pem: bytes | None
) -> SignatureResult:
    """Verify the manifest signature against a trusted Ed25519 public key."""
    signature_b64 = manifest.get("signature")
    if not signature_b64:
        return SignatureResult("unsigned", "no signature field in manifest")
    if trusted_public_key_pem is None:
        return SignatureResult("unverifiable", "no trusted public key configured on this host")
    try:
        from cryptography.exceptions import InvalidSignature  # type: ignore[import-not-found] # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]  # noqa: PLC0415
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import (  # type: ignore[import-not-found]  # noqa: PLC0415
            load_pem_public_key,
        )
    except ImportError:
        return SignatureResult("unverifiable", "cryptography package is not installed on this host")
    try:
        signature = base64.b64decode(str(signature_b64), validate=True)
        public_key = load_pem_public_key(trusted_public_key_pem)
    except Exception as exc:  # noqa: BLE001 - operator display only
        return SignatureResult("invalid", f"bad signature or key: {exc}")
    if not isinstance(public_key, Ed25519PublicKey):
        return SignatureResult("invalid", "trusted key is not Ed25519")
    try:
        public_key.verify(signature, canonical_manifest_bytes(manifest))
    except InvalidSignature:
        return SignatureResult("invalid", "signature does not match manifest")
    return SignatureResult("valid")


def _crypto() -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]  # noqa: PLC0415
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives.serialization import (  # type: ignore[import-not-found]  # noqa: PLC0415
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    return Ed25519PrivateKey, Encoding, NoEncryption, PrivateFormat, PublicFormat


def generate_key_pair() -> tuple[bytes, bytes]:
    """Create a new Ed25519 key pair as PEM (private, public)."""
    try:
        Ed25519PrivateKey, Encoding, NoEncryption, PrivateFormat, PublicFormat = _crypto()
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError("cryptography package is required for plugin signing") from exc
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public_pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return private_pem, public_pem


def sign_manifest(manifest: dict[str, Any], *, private_key_pem: bytes) -> dict[str, Any]:
    """Return a copy of the manifest carrying a base64 Ed25519 signature."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]  # noqa: PLC0415
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.serialization import (  # type: ignore[import-not-found]  # noqa: PLC0415
            load_pem_private_key,
        )
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError("cryptography package is required for plugin signing") from exc
    body = {k: v for k, v in manifest.items() if k != "signature"}
    private = load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("signing key is not Ed25519")
    signature = private.sign(canonical_manifest_bytes(body))
    signed = dict(body)
    signed["signature"] = base64.b64encode(signature).decode("ascii")
    return signed


def trusted_public_key_pem_from_env() -> bytes | None:
    """Read the operator-owned trusted public key file when configured."""
    path = load_settings().plugin_public_key_file.strip()
    if not path:
        return None
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def require_signed_in_production(
    manifest: dict[str, Any],
    *,
    trusted_public_key_pem: bytes | None,
    production: bool,
) -> SignatureResult:
    """In production, an unsigned or invalid manifest is refused.

    Returns the verification result. Raises ``ValueError`` in production
    when the result is not ``valid``, so the caller can refuse the load.
    Outside production the result is informational only.
    """
    result = verify_manifest_signature(manifest, trusted_public_key_pem=trusted_public_key_pem)
    if production and result.status != "valid":
        raise ValueError(
            f"plugin manifest refused in production: {result.status} ({result.detail})"
        )
    return result
