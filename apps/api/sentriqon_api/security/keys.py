"""API key generation and verification.

Keys are stored as salted PBKDF2-HMAC-SHA256 hashes; the plaintext key is shown
once at creation and never persisted (spec §12.2).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

_ITERATIONS = 200_000
_PREFIX = "sq"


def _derive(secret: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, _ITERATIONS)


def generate_api_key() -> tuple[str, str, str, str]:
    """Return ``(plaintext_key, lookup_id, salt_hex, hash_hex)``."""
    lookup = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_bytes(16)
    plaintext = f"{_PREFIX}_{lookup}_{secret}"
    return plaintext, lookup, salt.hex(), _derive(secret, salt).hex()


def parse_api_key(plaintext: str) -> tuple[str, str] | None:
    """Return ``(lookup_id, secret)`` or ``None`` if malformed."""
    parts = plaintext.split("_", 2)
    if len(parts) != 3 or parts[0] != _PREFIX or not parts[1] or not parts[2]:
        return None
    return parts[1], parts[2]


def verify_api_key(plaintext: str, salt_hex: str, key_hash_hex: str) -> bool:
    parsed = parse_api_key(plaintext)
    if parsed is None:
        return False
    _, secret = parsed
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(key_hash_hex)
    except ValueError:
        return False
    return hmac.compare_digest(_derive(secret, salt), expected)
