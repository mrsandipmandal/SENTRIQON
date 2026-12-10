"""API key hashing and parsing."""

from __future__ import annotations

from sentriqon_api.security.keys import (
    generate_api_key,
    parse_api_key,
    verify_api_key,
)


def test_roundtrip_verifies() -> None:
    plaintext, lookup, salt_hex, hash_hex = generate_api_key()

    assert parse_api_key(plaintext) == (lookup, plaintext.split("_", 2)[2])
    assert verify_api_key(plaintext, salt_hex, hash_hex) is True


def test_wrong_secret_is_rejected() -> None:
    _, lookup, salt_hex, hash_hex = generate_api_key()
    forged = f"sq_{lookup}_not-the-real-secret"

    assert verify_api_key(forged, salt_hex, hash_hex) is False


def test_malformed_keys_are_rejected() -> None:
    _, _, salt_hex, hash_hex = generate_api_key()

    assert parse_api_key("garbage") is None
    assert parse_api_key("sq_onlytwo") is None
    assert verify_api_key("garbage", salt_hex, hash_hex) is False
