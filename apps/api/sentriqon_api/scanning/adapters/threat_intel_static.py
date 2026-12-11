"""Offline threat-context adapter (spec §10.4, §11).

Runs only in a worker on stored bytes. It opens no network connection.
It reads one saved threat file and one saved SBOM or source file, or it
reads saved findings when no file is given. It never marks a finding as
confirmed. It creates context findings only.

Like Phases 4 to 7, the hash of each file is checked before use.
A change in the file stops the check for that file.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.models import Finding, FindingEvidence
from sentriqon_api.scanning.cloud import CloudValidationError, parse_sbom
from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    ArtifactRef,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.intelligence import (
    ComponentKey,
    FindingDraft,
    ThreatMatch,
    draft_for_finding,
    finding_components,
    lookup,
    lookup_components,
    sbom_components,
)
from sentriqon_api.scanning.threat_feed import ThreatFeedError, parse_threat_feed

SUPPORTED_KINDS = frozenset({"threat-feed", "sbom"})


def _read_checked(artifact: ArtifactRef) -> bytes | RawFinding:
    location = f"artifact:{artifact.id}#{artifact.kind}"
    try:
        data = Path(artifact.path).read_bytes()
    except OSError:
        return RawFinding(
            title="Saved file could not be read",
            category="threat_intel_unavailable",
            severity="info",
            confidence="high",
            affected_location=location,
            description="The stored file is gone or not readable. This file was not used.",
            evidence=f"artifact id {artifact.id}",
        )
    digest = hashlib.sha256(data).hexdigest()
    if digest != artifact.sha256:
        return RawFinding(
            title="Saved file does not match its recorded hash",
            category="threat_intel_tampered",
            severity="high",
            confidence="high",
            affected_location=location,
            description=(
                "The stored file hashes differently from intake. No threat check used this file."
            ),
            cwe_ids=["CWE-345"],
            evidence=f"expected {artifact.sha256}, observed {digest}",
        )
    return data


class ThreatIntelStaticAdapter(ScannerAdapter):
    plugin_id = "threat-intel-static"
    name = "Sentriqon threat context (saved records)"
    version = "1.0.0"
    asset_types = ("source", "cloud", "web", "api")
    capabilities = (
        "saved_threat_lookup",
        "cve_context_match",
        "kev_context_match",
        "epss_context_signal",
        "osv_context_match",
        "finding_drafts",
    )
    limitations = (
        "Offline only. No CVE, KEV, EPSS, or OSV feed was fetched in this phase.",
        "Saved records are context only. A match does not prove the weakness is present.",
        "Draft text is not a confirmed finding and must not be deployed automatically.",
        "No live AI model was called. Draft text uses stored facts only.",
    )

    def __init__(self, session: Session | None = None) -> None:
        self._session = session

    def inject_session(self, session: Session) -> None:
        self._session = session

    def health(self) -> AdapterHealth:
        return AdapterHealth(
            self.plugin_id,
            True,
            self.version,
            "in-process saved-record lookup; no network feed in this phase",
        )

    def validate_config(self, job: JobSpec) -> None:
        for artifact in job.artifacts:
            if artifact.kind not in SUPPORTED_KINDS:
                raise ValueError(f"unsupported artifact kind: {artifact.kind}")

    def prepare_job(self, job: JobSpec) -> dict[str, object]:
        return {
            "artifacts": [
                {"id": item.id, "kind": item.kind, "sha256": item.sha256} for item in job.artifacts
            ],
            "hosts": list(job.hosts),
        }

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        del guard  # offline only; no network access
        findings: list[RawFinding] = []

        feed = None
        feed_artifact: ArtifactRef | None = None
        components: tuple[ComponentKey, ...] = ()
        sbom_seen = False

        for artifact in job.artifacts:
            data = _read_checked(artifact)
            if isinstance(data, RawFinding):
                findings.append(data)
                continue
            if artifact.kind == "threat-feed":
                try:
                    feed = parse_threat_feed(data)
                    feed_artifact = artifact
                except ThreatFeedError as exc:
                    findings.append(
                        RawFinding(
                            title="Saved threat file could not be parsed",
                            category="threat_intel_parse_error",
                            severity="info",
                            confidence="high",
                            affected_location=f"artifact:{artifact.id}#threat-feed",
                            description=(
                                f"The file failed safety or format checks ({exc.code}). "
                                "No threat conclusion is drawn from it."
                            ),
                            evidence=f"{exc.code}: {exc}",
                        )
                    )
                    continue
                findings.append(
                    RawFinding(
                        title="Saved threat file read",
                        category="threat_intel_inventory",
                        severity="info",
                        confidence="high",
                        affected_location=f"artifact:{artifact.id}#threat-feed",
                        description=(
                            f"Parsed {len(feed.records)} saved records from {artifact.filename}. "
                            "Records are context only."
                        ),
                        standard_refs=["ISO27001-A.8.8"],
                        evidence=f"sha256 {artifact.sha256}",
                        raw={"records": len(feed.records)},
                    )
                )
            elif artifact.kind == "sbom":
                sbom_seen = True
                try:
                    document = parse_sbom(data)
                except CloudValidationError as exc:
                    findings.append(
                        RawFinding(
                            title="Saved SBOM file could not be parsed",
                            category="threat_intel_parse_error",
                            severity="info",
                            confidence="high",
                            affected_location=f"artifact:{artifact.id}#sbom",
                            description=(
                                f"The SBOM failed checks ({exc.code}). "
                                "No component match is drawn from it."
                            ),
                            evidence=f"{exc.code}: {exc}",
                        )
                    )
                    continue
                components = sbom_components(document.components)
                findings.append(
                    RawFinding(
                        title="SBOM components ready for saved-record match",
                        category="threat_intel_inventory",
                        severity="info",
                        confidence="high",
                        affected_location=f"artifact:{artifact.id}#sbom",
                        description=(
                            f"{len(document.components)} components were read from the SBOM. "
                            "They are matched by name. "
                            "Version is checked only when both sides give one."
                        ),
                        evidence=f"sha256 {artifact.sha256}",
                        raw={"components": len(document.components)},
                    )
                )

        stored = self._load_stored_findings(job)
        if feed is None:
            if stored:
                for finding, evidence in stored:
                    draft = draft_for_finding(finding, evidence, ())
                    findings.append(self._draft_finding(finding, draft, matched=False))
            return findings

        if feed_artifact is None:
            return findings
        for finding, evidence in stored:
            keys = components or finding_components(finding, evidence)
            matches = lookup(feed, finding=finding, evidence=evidence, components=keys)
            draft = draft_for_finding(finding, evidence, matches)
            for match in matches:
                findings.append(self._match_finding(finding, match, draft))
            findings.append(self._draft_finding(finding, draft, matched=bool(matches)))
        if not stored and sbom_seen and components:
            for match in lookup_components(feed, components):
                findings.append(
                    RawFinding(
                        title=f"Saved record may affect a component: {match.record.record_id}",
                        category="threat_context_match",
                        severity=match.record.severity
                        if match.record.severity != "none"
                        else "info",
                        confidence="medium",
                        affected_location=f"artifact:{feed_artifact.id}#threat-feed",
                        description=(
                            f"Saved record {match.record.record_id} matched SBOM component "
                            f"{match.component} ({match.match_kind}). "
                            "This is context only. It does not prove the weakness is present."
                        ),
                        evidence=f"component {match.component}",
                        raw={
                            "record_id": match.record.record_id,
                            "component": match.component,
                            "match_kind": match.match_kind,
                            "in_kev": match.record.in_kev,
                            "epss_score": match.record.epss_score,
                        },
                    )
                )
        return findings

    def _load_stored_findings(self, job: JobSpec) -> list[tuple[Finding, list[FindingEvidence]]]:
        session = self._session
        if session is None:
            return []
        rows = list(
            session.scalars(
                select(Finding)
                .where(Finding.tenant_id == job.tenant_id, Finding.target_id == job.target_id)
                .order_by(Finding.first_seen.asc())
            )
        )
        out: list[tuple[Finding, list[FindingEvidence]]] = []
        for finding in rows:
            evidence = list(
                session.scalars(
                    select(FindingEvidence).where(
                        FindingEvidence.tenant_id == job.tenant_id,
                        FindingEvidence.finding_id == finding.id,
                    )
                )
            )
            out.append((finding, evidence))
        return out

    def _match_finding(
        self, finding: Finding, match: ThreatMatch, draft: FindingDraft
    ) -> RawFinding:
        record = match.record
        evidence_hash = draft.evidence_sha256
        return RawFinding(
            title=f"Saved threat context for finding {finding.id}: {record.record_id}",
            category="threat_context_match",
            severity=record.severity if record.severity != "none" else "info",
            confidence="medium",
            affected_location=finding.affected_location,
            description=draft.summary,
            cwe_ids=list(finding.cwe_ids),
            standard_refs=list(finding.standard_refs),
            evidence=evidence_hash or record.record_id,
            raw={
                "record_id": record.record_id,
                "source": record.source,
                "match_kind": match.match_kind,
                "matched_id": match.matched_id,
                "component": match.component,
                "in_kev": record.in_kev,
                "epss_score": record.epss_score,
                "cvss_score": record.cvss_score,
                "finding_id": finding.id,
                "finding_confidence": finding.confidence,
            },
        )

    def _draft_finding(self, finding: Finding, draft: FindingDraft, *, matched: bool) -> RawFinding:
        return RawFinding(
            title=f"Draft explanation for finding {finding.id}",
            category="finding_draft",
            severity="info",
            confidence="low",
            affected_location=finding.affected_location,
            description=draft.summary,
            evidence=draft.evidence_sha256 or finding.id,
            raw={
                "finding_id": finding.id,
                "finding_confidence": finding.confidence,
                "status_note": draft.status_note,
                "impact": draft.impact,
                "remediation": draft.remediation,
                "missing": list(draft.missing),
                "matched": matched,
            },
        )
