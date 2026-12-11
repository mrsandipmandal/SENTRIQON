"""Saved threat records from customer-supplied files (spec §11.1).

Pure parsing, no network calls. The file is JSON with one top-level
``records`` list. Each record names one known weakness or one advisory.
We read only named fields and store them as shown in the file. We do not
claim the record matches a real feed entry.

Caps stop a huge or broken file. Text is cut to a safe length.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass

MAX_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 50_000
MAX_TEXT = 4_000

_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]*-[A-Z0-9._-]+$", re.IGNORECASE)
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "none"})


class ThreatFeedError(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _text(value: object, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = unicodedata.normalize("NFKC", value)
    cleaned = "".join(ch for ch in cleaned if ch >= " " or ch in "\n\t")
    return cleaned.strip()[:limit]


def _texts(value: object, limit: int, *, upper: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    out = tuple(_text(item, limit) for item in value)
    out = tuple(item.upper() if upper else item for item in out if item)
    return out


def _severity(value: object) -> str:
    text = _text(value).lower()
    return text if text in _SEVERITIES else "info"


def _score(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return min(1.0, max(0.0, number))


@dataclass(frozen=True)
class ThreatRecord:
    record_id: str
    source: str
    title: str
    severity: str
    cvss_score: float | None
    epss_score: float | None
    in_kev: bool
    osv_id: str
    aliases: tuple[str, ...]
    affected: tuple[str, ...]


@dataclass(frozen=True)
class ThreatFeed:
    records: tuple[ThreatRecord, ...]


def _parse_record(raw: object) -> ThreatRecord | None:
    if not isinstance(raw, dict):
        return None
    record_id = _text(raw.get("id")).upper()
    source = _text(raw.get("source"), 120).lower()
    if not record_id and not source:
        return None
    if record_id and not _ID_RE.match(record_id):
        return None
    aliases = _texts(raw.get("aliases"), 120, upper=True)
    affected = _texts(raw.get("affected"), 500)
    osv_id = _text(raw.get("osv_id"), 120).upper()
    return ThreatRecord(
        record_id=record_id,
        source=source or "unknown",
        title=_text(raw.get("title") or raw.get("summary")) or record_id or "Threat record",
        severity=_severity(raw.get("severity")),
        cvss_score=_score(raw.get("cvss_score")),
        epss_score=_score(raw.get("epss_score")),
        in_kev=bool(raw.get("in_kev")),
        osv_id=osv_id,
        aliases=aliases,
        affected=affected,
    )


def parse_threat_feed(data: bytes | str) -> ThreatFeed:
    if isinstance(data, bytes):
        if len(data) > MAX_BYTES:
            raise ThreatFeedError("threat_feed_too_large", "threat file is too large")
        text = data.decode("utf-8", errors="replace")
    else:
        text = data
        if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
            raise ThreatFeedError("threat_feed_too_large", "threat file is too large")
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise ThreatFeedError("invalid_json", "threat file is not valid JSON") from exc
    if not isinstance(value, dict) or not isinstance(value.get("records"), list):
        raise ThreatFeedError(
            "invalid_threat_feed", "threat file must be a JSON object with a records list"
        )
    raw_records = value["records"]
    if len(raw_records) > MAX_RECORDS:
        raise ThreatFeedError("threat_feed_too_large", "threat file has too many records")
    records = tuple(r for r in (_parse_record(item) for item in raw_records) if r is not None)
    return ThreatFeed(records=records)


def normalize_component_key(name: str, version: str = "") -> str:
    """One match key: lower-case name, plus version when both sides give one."""
    clean_name = re.sub(r"\s+", " ", _text(name, 300).lower()).strip()
    clean_version = _text(version, 120).lower().strip("v")
    return f"{clean_name}@{clean_version}" if clean_version else clean_name
