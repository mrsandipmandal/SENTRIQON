"""Report generation (spec §15.3).

Reports are generated in the control plane (no scanning) from persisted
findings. Phase 2 supports JSON and HTML; PDF/SARIF are later increments.
"""

from __future__ import annotations

import hashlib
import html
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc, utcnow
from sentriqon_api.db.models import Finding, Report, ToolRun
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.services import approvals, inventory, scopes, targets
from sentriqon_api.services.scans import get_scan

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

DISCLAIMER = (
    "Automated testing cannot prove an application is secure. Results are "
    "limited to the stated scope, environment, test window, tools and versions."
)


def _iso(value: datetime | None) -> str | None:
    return as_utc(value).isoformat() if value is not None else None


def build_document(session: Session, *, tenant_id: str, scan_id: str) -> dict[str, Any]:
    scan = get_scan(session, tenant_id=tenant_id, scan_id=scan_id)
    plan = approvals.get_plan(session, tenant_id=tenant_id, plan_id=scan.plan_id)
    scope = scopes.get_scope(session, tenant_id=tenant_id, scope_id=plan.scope_id)
    target = targets.get_target(session, tenant_id=tenant_id, target_id=plan.target_id)

    findings = list(
        session.scalars(
            select(Finding).where(Finding.tenant_id == tenant_id, Finding.scan_id == scan.id)
        )
    )
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.title.lower()))
    runs = list(
        session.scalars(
            select(ToolRun).where(ToolRun.tenant_id == tenant_id, ToolRun.scan_id == scan.id)
        )
    )

    counts = {level: 0 for level in _SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    test_plan: list[dict[str, Any]] = []
    contract = inventory.ws_contract_for_target(session, tenant_id=tenant_id, target_id=target.id)
    if contract is not None:
        try:
            from sentriqon_api.scanning.ws_contract import parse_contract
            from sentriqon_api.scanning.ws_contract import test_plan as build

            test_plan = build(parse_contract(contract))
        except ValueError:
            test_plan = []

    return {
        "report_version": "1.0",
        "generated_at": utcnow().isoformat(),
        "tenant_id": tenant_id,
        "scan": {
            "id": scan.id,
            "status": scan.status,
            "started_at": _iso(scan.started_at),
            "finished_at": _iso(scan.finished_at),
            "plan_id": plan.id,
            "profile": plan.profile,
            "environment": plan.environment,
        },
        "target": {"id": target.id, "kind": target.kind, "value": target.value},
        "scope": {
            "hosts": scope.hosts,
            "url_prefixes": scope.url_prefixes,
            "ports": scope.ports,
            "exclusions": scope.exclusions,
            "allowed_test_categories": scope.allowed_test_categories,
            "allow_private": scope.allow_private,
            "expires_at": _iso(scope.expires_at),
        },
        "tools": [
            {
                "plugin_id": run.plugin_id,
                "version": run.plugin_version,
                "ruleset_version": run.ruleset_version,
                "status": run.status,
                "findings": run.finding_count,
            }
            for run in runs
        ],
        "summary": {"total": len(findings), "by_severity": counts},
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "affected_location": f.affected_location,
                "description": f.description,
                "cwe_ids": f.cwe_ids,
                "standard_refs": f.standard_refs,
                "tool_provenance": f.tool_provenance,
                "first_seen": _iso(f.first_seen),
                "last_seen": _iso(f.last_seen),
            }
            for f in findings
        ],
        "coverage": {
            "tested_categories": scope.allowed_test_categories,
            "excluded": scope.exclusions,
            "gaps": [
                "Only adapters that were available and enabled ran; see tools.",
                "No manual verification or exploit confirmation was performed.",
            ],
            "test_plan": test_plan,
        },
        "disclaimer": DISCLAIMER,
    }


def render_html(document: dict[str, Any]) -> str:
    scan = document["scan"]
    target = document["target"]
    summary = document["summary"]
    rows = []
    for finding in document["findings"]:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(finding['severity']).upper())}</td>"
            f"<td>{html.escape(finding['title'])}</td>"
            f"<td>{html.escape(finding['affected_location'])}</td>"
            f"<td>{html.escape(finding['confidence'])}</td>"
            "</tr>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Sentriqon report {html.escape(scan["id"])}</title></head>
<body>
<h1>Sentriqon Security Assessment</h1>
<p><strong>Target:</strong> {html.escape(target["value"])} ({html.escape(target["kind"])})</p>
<p><strong>Scan:</strong> {html.escape(scan["id"])} &middot; {html.escape(scan["status"])}
&middot; profile {html.escape(scan["profile"])} &middot; {html.escape(scan["environment"])}</p>
<h2>Summary</h2>
<p>Total findings: {summary["total"]}</p>
<ul>{"".join(f"<li>{html.escape(k)}: {v}</li>" for k, v in summary["by_severity"].items())}</ul>
<h2>Findings</h2>
<table border="1" cellpadding="4">
<thead><tr><th>Severity</th><th>Title</th><th>Location</th><th>Confidence</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="4">No findings</td></tr>'}</tbody>
</table>
<h2>Scope</h2>
<p>Hosts: {html.escape(", ".join(document["scope"]["hosts"]))}</p>
<h2>Limitations</h2>
<p>{html.escape(document["disclaimer"])}</p>
</body></html>
"""


def generate_report(
    session: Session, *, tenant_id: str, scan_id: str, report_format: str
) -> Report:
    document = build_document(session, tenant_id=tenant_id, scan_id=scan_id)
    if report_format == "json":
        content = json.dumps(document, indent=2, sort_keys=True)
    elif report_format == "html":
        content = render_html(document)
    else:
        raise PolicyViolation(
            "unsupported_format", f"unsupported report format: {report_format}", status_code=400
        )

    report = Report(
        tenant_id=tenant_id,
        scan_id=scan_id,
        format=report_format,
        status="ready",
        content=content,
        sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
    )
    session.add(report)
    session.flush()
    return report
