"""Phase 8 units: saved threat records, safe match rules, draft text."""

from __future__ import annotations

import pytest

from sentriqon_api.db.models import Finding, FindingEvidence
from sentriqon_api.scanning.intelligence import draft_for_finding, lookup
from sentriqon_api.scanning.threat_feed import ThreatFeedError, parse_threat_feed
from sentriqon_api.services.artifacts import detect_kind


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = {
        "id": "fnd_1",
        "tenant_id": "ten_1",
        "scan_id": "scn_1",
        "target_id": "tgt_1",
        "fingerprint": "fp1",
        "title": "requests CVE-2024-0001",
        "category": "dependency_vulnerability",
        "severity": "high",
        "confidence": "high",
        "affected_location": "artifact:sbom.json#requests",
        "description": "pkg:pypi/requests@2.31.0 password=keep-me-secret",
        "cwe_ids": ["CWE-1104"],
        "standard_refs": [],
        "tool_provenance": {},
    }
    base.update(kw)
    return Finding(**base)  # type: ignore[arg-type]


def test_parse_feed_and_reject_bad_json() -> None:
    feed = parse_threat_feed(
        b'{"records":[{"id":"CVE-2024-0001","source":"KEV","severity":"HIGH",'
        b'"epss_score":0.9,"in_kev":true,"affected":["requests@2.31.0"]}]}'
    )
    assert len(feed.records) == 1
    assert feed.records[0].epss_score == 0.9
    assert feed.records[0].in_kev is True
    with pytest.raises(ThreatFeedError):
        parse_threat_feed(b"{}")
    with pytest.raises(ThreatFeedError):
        parse_threat_feed(b"not json")


def test_detect_threat_feed_kind() -> None:
    data = b'{"records":[{"id":"CVE-2024-0001","source":"test"}]}'
    assert detect_kind([], "threat-feed", data) == "threat-feed"


def test_match_by_cve_and_component_version() -> None:
    feed = parse_threat_feed(
        b'{"records":[{"id":"CVE-2024-0001","source":"test","severity":"high",'
        b'"affected":["requests@2.31.0"]}]}'
    )
    matches = lookup(feed, finding=_finding())
    assert len(matches) == 1
    assert matches[0].match_kind == "cve"
    assert matches[0].matched_id == "CVE-2024-0001"


def test_version_mismatch_does_not_match_by_version() -> None:
    feed = parse_threat_feed(
        b'{"records":[{"id":"CVE-2024-0002","source":"test","affected":["requests@9.9.9"]}]}'
    )
    finding = _finding(title="requests issue", description="pkg:pypi/requests@2.31.0")
    assert lookup(feed, finding=finding) == ()


def test_draft_never_confirms_and_redacts_secret() -> None:
    finding = _finding(confidence="high")
    evidence = [
        FindingEvidence(tenant_id="ten_1", finding_id="fnd_1", excerpt="x", sha256="abc123")
    ]
    draft = draft_for_finding(finding, evidence, ())
    assert "not confirmed" in draft.status_note.lower()
    assert "keep-me-secret" not in draft.summary
    assert draft.evidence_sha256 == "abc123"
    assert draft.match_count == 0
