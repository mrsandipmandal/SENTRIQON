"""Read-only threat lookup and finding drafts (spec §10.4, §11).

These functions read saved records only. They open no connection.
They filter every query by tenant. A record match is context only.
A draft never confirms a finding.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Finding, FindingEvidence
from sentriqon_api.errors import NotFound, PolicyViolation
from sentriqon_api.scanning.cloud import parse_sbom
from sentriqon_api.scanning.intelligence import (
    ComponentKey,
    FindingDraft,
    ThreatMatch,
    draft_for_finding,
    finding_components,
    lookup,
    sbom_components,
)
from sentriqon_api.scanning.threat_feed import ThreatFeed, parse_threat_feed
from sentriqon_api.services import artifacts as artifacts_service

NOTE = "Saved-record context only. This does not prove the weakness is present."


def _finding(session: Session, *, tenant_id: str, finding_id: str) -> Finding:
    finding = session.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.tenant_id == tenant_id)
    )
    if finding is None:
        raise NotFound("finding not found")
    return finding


def _evidence(session: Session, *, tenant_id: str, finding_id: str) -> list[FindingEvidence]:
    return list(
        session.scalars(
            select(FindingEvidence).where(
                FindingEvidence.tenant_id == tenant_id,
                FindingEvidence.finding_id == finding_id,
            )
        )
    )


def _load_feed(artifact_id: str | None, *, tenant_id: str, session: Session) -> ThreatFeed | None:
    """Load a saved threat file from an uploaded artifact. No fallback."""
    if not artifact_id:
        return None
    artifact = artifacts_service.get_artifact(session, tenant_id=tenant_id, artifact_id=artifact_id)
    if artifact.kind != "threat-feed":
        raise PolicyViolation(
            "artifact_not_threat_feed", "artifact is not a saved threat file", status_code=422
        )
    return parse_threat_feed(artifacts_service.read_artifact(artifact))


def _components_from_artifact(
    artifact_id: str | None, *, tenant_id: str, session: Session
) -> tuple[ComponentKey, ...] | None:
    if not artifact_id:
        return None
    artifact = artifacts_service.get_artifact(session, tenant_id=tenant_id, artifact_id=artifact_id)
    if artifact.kind != "sbom":
        return None
    try:
        document = parse_sbom(artifacts_service.read_artifact(artifact))
    except Exception:  # noqa: BLE001 - bad SBOM means no extra components
        return None
    return sbom_components(document.components)


def _feed_id(*, threat_artifact_id: str | None, artifact_id: str | None) -> str | None:
    return threat_artifact_id or artifact_id


def lookup_for_finding(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    threat_artifact_id: str | None = None,
    sbom_artifact_id: str | None = None,
    artifact_id: str | None = None,
) -> tuple[Finding, tuple[ThreatMatch, ...]]:
    finding = _finding(session, tenant_id=tenant_id, finding_id=finding_id)
    feed_artifact = _feed_id(threat_artifact_id=threat_artifact_id, artifact_id=artifact_id)
    feed = _load_feed(feed_artifact, tenant_id=tenant_id, session=session)
    if feed is None:
        raise PolicyViolation(
            "threat_feed_unavailable",
            "no saved threat file is available",
            status_code=409,
        )
    evidence = _evidence(session, tenant_id=tenant_id, finding_id=finding.id)
    extra = _components_from_artifact(sbom_artifact_id, tenant_id=tenant_id, session=session)
    keys = extra or finding_components(finding, evidence)
    matches = lookup(feed, finding=finding, evidence=evidence, components=keys)
    return finding, matches


def draft_for(
    session: Session,
    *,
    tenant_id: str,
    finding_id: str,
    threat_artifact_id: str | None = None,
    sbom_artifact_id: str | None = None,
    artifact_id: str | None = None,
) -> FindingDraft:
    finding = _finding(session, tenant_id=tenant_id, finding_id=finding_id)
    evidence = _evidence(session, tenant_id=tenant_id, finding_id=finding.id)
    matches: tuple[ThreatMatch, ...] = ()
    feed_artifact = _feed_id(threat_artifact_id=threat_artifact_id, artifact_id=artifact_id)
    try:
        feed = _load_feed(feed_artifact, tenant_id=tenant_id, session=session)
    except PolicyViolation:
        feed = None
    if feed is not None:
        extra = _components_from_artifact(sbom_artifact_id, tenant_id=tenant_id, session=session)
        keys = extra or finding_components(finding, evidence)
        matches = lookup(feed, finding=finding, evidence=evidence, components=keys)
    return draft_for_finding(finding, evidence, matches)


def match_view(match: ThreatMatch) -> dict[str, object]:
    record = match.record
    return {
        "record_id": record.record_id or record.osv_id or "unknown",
        "source": record.source,
        "title": record.title,
        "severity": record.severity,
        "match_kind": match.match_kind,
        "matched_id": match.matched_id,
        "component": match.component,
        "in_kev": record.in_kev,
        "epss_score": record.epss_score,
        "cvss_score": record.cvss_score,
        "note": NOTE,
    }
