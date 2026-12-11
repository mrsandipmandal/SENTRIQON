"""Safe threat lookup and draft text for one finding (spec §10.4, §11).

This code reads saved records only. It opens no connection. It matches
only facts already in the finding, its evidence, or a saved record.

Rules:
- Match by exact CVE id in the title, location, or evidence text.
- Match by component name, and version only when both sides have one.
- A matched record is context. It never proves the weakness is present.
- Draft text cites the finding id and the evidence hash. It names what
  is missing. It never marks a finding as confirmed.
- We cut text to a safe length and strip control or hidden text.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from sentriqon_api.db.models import Finding, FindingEvidence
from sentriqon_api.scanning.cloud import SbomComponent
from sentriqon_api.scanning.normalizer import redact
from sentriqon_api.scanning.threat_feed import (
    ThreatFeed,
    ThreatRecord,
    normalize_component_key,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_PURL_RE = re.compile(r"pkg:[A-Za-z0-9./_+-]+(?:@[A-Za-z0-9.+_-]+)?", re.IGNORECASE)
_MAX_MATCHES = 20
_MAX_TEXT = 4_000


def _clean(value: object) -> str:
    text = unicodedata.normalize("NFKC", str(value or ""))
    text = "".join(ch for ch in text if ch >= " " or ch in "\n\t")
    return re.sub(r"\s+", " ", text).strip()[:_MAX_TEXT]


def _cve_ids(text: str) -> set[str]:
    return {m.upper() for m in _CVE_RE.findall(text)}


def _record_ids(record: ThreatRecord) -> set[str]:
    ids = {record.record_id.upper()} if record.record_id else set()
    ids.update(a.upper() for a in record.aliases if a)
    if record.osv_id:
        ids.add(record.osv_id.upper())
    return ids


def _purl_name_version(purl: str) -> tuple[str, str]:
    body = purl[4:] if purl.lower().startswith("pkg:") else purl
    body = body.split("?", 1)[0].split("#", 1)[0]
    if "/" in body:
        body = body.rsplit("/", 1)[-1]
    if "@" in body:
        name, version = body.rsplit("@", 1)
        return name.strip().lower(), version.strip()
    return body.strip().lower(), ""


@dataclass(frozen=True)
class ComponentKey:
    name: str
    version: str

    @property
    def key(self) -> str:
        return normalize_component_key(self.name, self.version)


def finding_components(
    finding: Finding, evidence: list[FindingEvidence] | None = None
) -> tuple[ComponentKey, ...]:
    """Names that may name a component. No text is changed."""
    texts = [finding.title, finding.description, finding.affected_location]
    for item in evidence or []:
        texts.append(item.excerpt)
    found: dict[str, ComponentKey] = {}
    for text in texts:
        for match in _PURL_RE.findall(text):
            name, version = _purl_name_version(match)
            if name:
                key = ComponentKey(name, version)
                found[key.key] = key
    return tuple(found.values())


def sbom_components(components: tuple[SbomComponent, ...]) -> tuple[ComponentKey, ...]:
    out: dict[str, ComponentKey] = {}
    for item in components:
        if item.purl:
            name, version = _purl_name_version(item.purl)
            if name:
                key = ComponentKey(name, version or item.version)
                out[key.key] = key
                continue
        if item.name:
            key = ComponentKey(item.name.strip().lower(), item.version)
            out[key.key] = key
    return tuple(out.values())


@dataclass(frozen=True)
class ThreatMatch:
    record: ThreatRecord
    match_kind: str
    matched_id: str
    component: str


def _component_match(
    record: ThreatRecord,
    by_name: dict[str, ComponentKey],
    by_bare: dict[str, ComponentKey],
) -> ThreatMatch | None:
    for affected in record.affected:
        name_part, sep, version_part = affected.strip().partition("@")
        if not sep:
            parts = name_part.rsplit(None, 1)
            name_part, version_part = (parts[0], parts[1]) if len(parts) == 2 else (name_part, "")
        comp = by_name.get(normalize_component_key(name_part, version_part))
        kind = "component_version" if comp else ""
        if comp is None and not version_part:
            comp = by_bare.get(normalize_component_key(name_part))
            kind = "component" if comp else ""
        if comp is not None and kind:
            return ThreatMatch(record, kind, record.record_id, comp.key)
    return None


def _indexes(
    keys: tuple[ComponentKey, ...],
) -> tuple[dict[str, ComponentKey], dict[str, ComponentKey]]:
    by_name = {c.key: c for c in keys}
    by_bare: dict[str, ComponentKey] = {}
    for c in keys:
        by_bare.setdefault(normalize_component_key(c.name), c)
    return by_name, by_bare


def lookup(
    feed: ThreatFeed,
    *,
    finding: Finding,
    evidence: list[FindingEvidence] | None = None,
    components: tuple[ComponentKey, ...] | None = None,
) -> tuple[ThreatMatch, ...]:
    """Match saved records to one finding. Pure logic, no network."""
    texts = [finding.title, finding.description, finding.affected_location]
    for item in evidence or []:
        texts.append(item.excerpt)
    wanted_cves = set()
    for text in texts:
        wanted_cves.update(_cve_ids(text))

    keys = components if components is not None else finding_components(finding, evidence)
    by_name, by_bare = _indexes(keys)
    matches: list[ThreatMatch] = []
    for record in feed.records:
        hit_cve = next((i for i in sorted(_record_ids(record) & wanted_cves)), "")
        if hit_cve:
            matches.append(ThreatMatch(record, "cve", hit_cve, ""))
            continue
        match = _component_match(record, by_name, by_bare)
        if match is not None:
            matches.append(match)
        if len(matches) >= _MAX_MATCHES:
            break
    return tuple(matches[:_MAX_MATCHES])


def lookup_components(
    feed: ThreatFeed, components: tuple[ComponentKey, ...]
) -> tuple[ThreatMatch, ...]:
    """Match saved records to component names only. No finding text."""
    by_name, by_bare = _indexes(components)
    matches: list[ThreatMatch] = []
    for record in feed.records:
        match = _component_match(record, by_name, by_bare)
        if match is not None:
            matches.append(match)
        if len(matches) >= _MAX_MATCHES:
            break
    return tuple(matches[:_MAX_MATCHES])


def _match_line(match: ThreatMatch) -> str:
    record = match.record
    parts = [f"Saved record {record.record_id or record.osv_id or 'unknown'} ({record.source})."]
    if record.title and record.title != record.record_id:
        parts.append(record.title)
    if match.match_kind == "cve":
        parts.append(f"Matched by CVE id {match.matched_id}.")
    elif match.match_kind == "component_version":
        parts.append(f"Matched component {match.component} by name and version.")
    else:
        parts.append(f"Matched component {match.component} by name only. Version was not checked.")
    if record.cvss_score is not None:
        parts.append(f"Score in saved record: {record.cvss_score}.")
    if record.epss_score is not None:
        parts.append(
            "Speed of attack signal in saved record: EPSS "
            f"{record.epss_score:.4f}. This is a ranking signal, not proof."
        )
    if record.in_kev:
        parts.append("Saved record says this id is in the known exploited list (KEV).")
    return " ".join(parts)


@dataclass(frozen=True)
class FindingDraft:
    finding_id: str
    title: str
    status_note: str
    summary: str
    impact: str
    remediation: str
    missing: tuple[str, ...]
    evidence_sha256: str
    match_count: int


def draft_for_finding(
    finding: Finding,
    evidence: list[FindingEvidence] | None = None,
    matches: tuple[ThreatMatch, ...] = (),
) -> FindingDraft:
    """Draft text from finding facts only. It never confirms a finding."""
    evidence_items = list(evidence or [])
    evidence_hash = evidence_items[0].sha256 if evidence_items else ""
    description = _clean(redact(finding.description))
    title = _clean(redact(finding.title))
    location = _clean(finding.affected_location)

    summary_bits = [f"Finding {finding.id}: {title} at {location}."]
    if description:
        summary_bits.append(description)
    summary_bits.append(
        "This draft uses only the stored finding and its saved evidence. "
        "It does not prove the weakness is present."
    )
    if matches:
        summary_bits.append("Saved threat context:")
        summary_bits.extend(_match_line(m) for m in matches)

    if finding.confidence == "confirmed" and evidence_items:
        status_note = (
            "Stored confidence is confirmed and evidence is saved. "
            "The draft still does not verify the weakness."
        )
    elif evidence_items:
        status_note = (
            "This finding is not confirmed. Saved evidence exists, but proof is not shown here."
        )
    else:
        status_note = "This finding is not confirmed. No saved evidence was found."

    missing: list[str] = []
    if not evidence_items:
        missing.append("saved evidence excerpt")
    if finding.confidence != "confirmed":
        missing.append("proof that the weakness can be reached and used")
    if not matches:
        missing.append("a saved threat record that matches this finding")

    impact_bits = [
        "Impact is not proven by this draft.",
        f"Stored severity is {finding.severity} and stored confidence is {finding.confidence}.",
    ]
    if any(m.record.in_kev for m in matches):
        impact_bits.append(
            "A matched saved record says known exploitation exists. "
            "Check this finding first, but confirm reachability in your system."
        )
    high_epss = [
        m for m in matches if m.record.epss_score is not None and m.record.epss_score >= 0.5
    ]
    if high_epss:
        impact_bits.append(
            "A matched saved record has a high EPSS score. "
            "Use it only to rank work. It does not prove attack on this system."
        )

    remediation = (
        "Suggested next steps (draft only, needs human review): "
        "1) Confirm the location and reachability. "
        "2) Update the named component to a fixed version, or apply the vendor fix. "
        "3) Re-test the same location. "
        "4) Close only after a clean re-test or a written human decision. "
        "Do not deploy this draft automatically."
    )
    if finding.confidence != "confirmed":
        remediation += " Review auth, crypto, and business logic fixes with a person."

    return FindingDraft(
        finding_id=finding.id,
        title=title,
        status_note=status_note,
        summary=_clean(" ".join(summary_bits)),
        impact=_clean(" ".join(impact_bits)),
        remediation=_clean(remediation),
        missing=tuple(missing),
        evidence_sha256=evidence_hash,
        match_count=len(matches),
    )
