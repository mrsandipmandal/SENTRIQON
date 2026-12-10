"""Normalise and redact scanner output before persistence (spec §10.3)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from sentriqon_api.scanning.contracts import CONFIDENCES, SEVERITIES, RawFinding
from sentriqon_api.scanning.egress import EgressGuard

_HEADER_SECRET = re.compile(
    r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)"
    r"\s*:\s*.*$"
)
_KEY_VALUE_SECRET = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)"
    r"\s*[:=]\s*[^\s&\"']+"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]+")


def redact(text: str) -> str:
    """Remove credentials from evidence before storing or showing it."""
    cleaned = _HEADER_SECRET.sub(lambda m: f"{m.group(1).title()}: [REDACTED]", text)
    cleaned = _BEARER.sub("Bearer [REDACTED]", cleaned)
    return _KEY_VALUE_SECRET.sub(lambda m: f"{m.group(1)}=[REDACTED]", cleaned)


def fingerprint(*, title: str, category: str, affected_location: str) -> str:
    material = "\x00".join(part.strip().lower() for part in (title, category, affected_location))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NormalizedFinding:
    title: str
    category: str
    severity: str
    confidence: str
    affected_location: str
    description: str
    cwe_ids: list[str]
    standard_refs: list[str]
    excerpt: str
    evidence_sha256: str
    fingerprint: str


def normalize(
    raw: RawFinding, *, provenance: dict[str, object], guard: EgressGuard
) -> NormalizedFinding:
    if raw.affected_location.startswith(("http://", "https://")):
        guard.check_url(raw.affected_location)

    severity = raw.severity.lower()
    if severity not in SEVERITIES:
        severity = "info"
    confidence = raw.confidence.lower()
    if confidence not in CONFIDENCES:
        confidence = "low"

    excerpt = redact(raw.evidence or raw.description)
    return NormalizedFinding(
        title=raw.title.strip()[:300],
        category=raw.category.strip()[:100],
        severity=severity,
        confidence=confidence,
        affected_location=raw.affected_location[:2048],
        description=redact(raw.description),
        cwe_ids=[c for c in raw.cwe_ids if c],
        standard_refs=[s for s in raw.standard_refs if s],
        excerpt=excerpt,
        evidence_sha256=hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
        fingerprint=fingerprint(
            title=raw.title,
            category=raw.category,
            affected_location=raw.affected_location,
        ),
    )
