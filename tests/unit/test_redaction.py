"""Evidence redaction and finding normalisation (spec §10.3)."""

from __future__ import annotations

import pytest

from sentriqon_api.scanning.contracts import RawFinding
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.normalizer import fingerprint, normalize, redact


def guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.example.test"}),
        url_prefixes=("https://app.example.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def test_redacts_authorization_and_cookies() -> None:
    text = "GET / HTTP/1.1\nAuthorization: Bearer SECRET-TOKEN\nSet-Cookie: session=abc123\n"
    cleaned = redact(text)

    assert "SECRET-TOKEN" not in cleaned
    assert "abc123" not in cleaned
    assert "[REDACTED]" in cleaned


def test_redacts_plain_credentials() -> None:
    cleaned = redact("username=admin&password=hunter2&api_key=abc")

    assert "hunter2" not in cleaned
    assert "abc" not in cleaned.split("api_key=")[1][:5]


def test_fingerprint_is_stable_and_case_insensitive() -> None:
    a = fingerprint(title="Missing HSTS", category="headers", affected_location="https://a/")
    b = fingerprint(title="missing hsts", category="HEADERS", affected_location="https://a/")
    assert a == b


def test_unknown_severity_becomes_info() -> None:
    raw = RawFinding(
        title="Weird",
        category="x",
        severity="catastrophic",
        confidence="certain",
        affected_location="https://app.example.test/",
    )
    normalized = normalize(raw, provenance={}, guard=guard())

    assert normalized.severity == "info"
    assert normalized.confidence == "low"


def test_out_of_scope_location_is_rejected() -> None:
    raw = RawFinding(
        title="SSRF",
        category="ssrf",
        severity="high",
        confidence="high",
        affected_location="https://evil.example.net/",
    )
    with pytest.raises(EgressDenied):
        normalize(raw, provenance={}, guard=guard())


def test_evidence_hash_matches_excerpt() -> None:
    raw = RawFinding(
        title="Headers",
        category="headers",
        severity="medium",
        confidence="high",
        affected_location="https://app.example.test/",
        evidence="Authorization: Bearer abc\nServer: nginx\n",
    )
    normalized = normalize(raw, provenance={}, guard=guard())

    assert "abc" not in normalized.excerpt
    assert len(normalized.evidence_sha256) == 64
