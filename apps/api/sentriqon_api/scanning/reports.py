"""Report generation (spec §15.3).

Reports are generated in the control plane (no scanning) from persisted
findings. Formats: json, html, sarif, csv, pdf (see ADR-0019). The PDF uses
the built-in Helvetica font; non-ASCII becomes ``?``.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentriqon_api.db.base import as_utc, utcnow
from sentriqon_api.db.models import Finding, Remediation, Report, Retest, ToolRun
from sentriqon_api.errors import PolicyViolation
from sentriqon_api.services import approvals, inventory, scopes, targets
from sentriqon_api.services.scans import get_scan

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}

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
    remediation_by_finding: dict[str, list[Remediation]] = {}
    retest_by_finding: dict[str, list[Retest]] = {}
    for finding in findings:
        remediation_by_finding[finding.id] = list(
            session.scalars(
                select(Remediation).where(
                    Remediation.tenant_id == tenant_id, Remediation.finding_id == finding.id
                )
            )
        )
        retest_by_finding[finding.id] = list(
            session.scalars(
                select(Retest).where(Retest.tenant_id == tenant_id, Retest.finding_id == finding.id)
            )
        )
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
        "report_version": "1.1",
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
                "assignee_id": f.assignee_id,
                "due_at": _iso(f.due_at),
                "affected_location": f.affected_location,
                "description": f.description,
                "cwe_ids": f.cwe_ids,
                "standard_refs": f.standard_refs,
                "tool_provenance": f.tool_provenance,
                "first_seen": _iso(f.first_seen),
                "last_seen": _iso(f.last_seen),
                "remediations": [
                    {
                        "id": r.id,
                        "status": r.status,
                        "summary": r.summary,
                        "created_by": r.created_by,
                        "created_at": _iso(r.created_at),
                    }
                    for r in remediation_by_finding.get(f.id, [])
                ],
                "retests": [
                    {
                        "id": r.id,
                        "status": r.status,
                        "scan_id": r.scan_id,
                        "build_ref": r.build_ref,
                        "result_note": r.result_note,
                        "requested_by": r.requested_by,
                        "created_at": _iso(r.created_at),
                        "decided_at": _iso(r.decided_at),
                    }
                    for r in retest_by_finding.get(f.id, [])
                ],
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
        "methodology": {
            "approach": (
                "Findings come from approved, scope-bound automated adapters run in "
                "the worker. Coverage is contract-driven where customer documents "
                "were supplied; no blind discovery or exploit confirmation runs."
            ),
            "test_categories": scope.allowed_test_categories,
            "limitations": [
                "Automated results are limited to the stated scope, tools and versions.",
                "A clean result is not proof that the target is secure.",
            ],
        },
        "disclaimer": DISCLAIMER,
    }


def render_html(document: dict[str, Any]) -> str:
    scan = document["scan"]
    target = document["target"]
    summary = document["summary"]
    scope = document["scope"]
    coverage = document.get("coverage") or {}
    methodology = document.get("methodology") or {}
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
    tool_rows = []
    for tool in document.get("tools") or []:
        tool_rows.append(
            "<tr>"
            f"<td>{html.escape(str(tool.get('plugin_id', '')))}</td>"
            f"<td>{html.escape(str(tool.get('version', '')))}</td>"
            f"<td>{html.escape(str(tool.get('ruleset_version', '')))}</td>"
            f"<td>{html.escape(str(tool.get('status', '')))}</td>"
            "</tr>"
        )
    gap_items = "".join(
        f"<li>{html.escape(str(item))}</li>" for item in (coverage.get("gaps") or [])
    )
    limitation_items = "".join(
        f"<li>{html.escape(str(item))}</li>"
        for item in (methodology.get("limitations") or [document["disclaimer"]])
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
<h2>Scope</h2>
<p>Hosts: {html.escape(", ".join(scope.get("hosts") or []))}</p>
<p>URL prefixes: {html.escape(", ".join(scope.get("url_prefixes") or []))}</p>
<p>Ports: {html.escape(", ".join(str(p) for p in scope.get("ports") or []))}</p>
<p>Exclusions: {html.escape(", ".join(scope.get("exclusions") or []))}</p>
<p>Allowed test categories: {html.escape(", ".join(scope.get("allowed_test_categories") or []))}</p>
<p>Scope expires at: {html.escape(str(scope.get("expires_at") or ""))}</p>
<h2>Methodology</h2>
<p>{html.escape(str(methodology.get("approach", "")))}</p>
<p>Test categories: {html.escape(", ".join(methodology.get("test_categories") or []))}</p>
<h2>Tools and versions</h2>
<table border="1" cellpadding="4">
<thead><tr><th>Tool</th><th>Version</th><th>Ruleset</th><th>Status</th></tr></thead>
<tbody>{"".join(tool_rows) or '<tr><td colspan="4">No tool runs recorded</td></tr>'}</tbody>
</table>
<h2>Coverage gaps</h2>
<ul>{gap_items}</ul>
<h2>Findings</h2>
<table border="1" cellpadding="4">
<thead><tr><th>Severity</th><th>Title</th><th>Location</th><th>Confidence</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="4">No findings</td></tr>'}</tbody>
</table>
<h2>Limitations</h2>
<ul>{limitation_items}</ul>
<p>{html.escape(document["disclaimer"])}</p>
</body></html>
"""


def render_sarif(document: dict[str, Any]) -> str:
    """Render a minimal SARIF 2.1.0 log from the stored document facts."""
    rules = []
    results = []
    seen: dict[str, str] = {}
    for finding in document["findings"]:
        rule_id = str(finding.get("category") or "finding")
        if rule_id not in seen:
            seen[rule_id] = rule_id
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "fullDescription": {"text": f"Category {rule_id} from Sentriqon."},
                }
            )
        properties: dict[str, Any] = {
            "sentriqonFindingId": finding["id"],
            "sentriqonStatus": finding["status"],
            "sentriqonConfidence": finding["confidence"],
            "cweIds": finding.get("cwe_ids", []),
            "standardRefs": finding.get("standard_refs", []),
        }
        if finding.get("assignee_id"):
            properties["sentriqonAssigneeId"] = finding["assignee_id"]
        if finding.get("due_at"):
            properties["sentriqonDueAt"] = finding["due_at"]
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVELS.get(str(finding.get("severity", "")), "note"),
                "message": {"text": str(finding.get("title", ""))},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(finding.get("affected_location", ""))}
                        }
                    }
                ],
                "properties": properties,
            }
        )
    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Sentriqon", "version": "1.0", "rules": rules}},
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2, sort_keys=True)


def render_csv(document: dict[str, Any]) -> str:
    """Render one row per finding. Values are stored facts only."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        [
            "finding_id",
            "severity",
            "title",
            "category",
            "status",
            "confidence",
            "affected_location",
            "assignee_id",
            "due_at",
            "cwe_ids",
            "standard_refs",
            "first_seen",
            "last_seen",
            "remediation_status",
            "retest_status",
        ]
    )
    for finding in document["findings"]:
        remediations = finding.get("remediations", [])
        retests = finding.get("retests", [])
        writer.writerow(
            [
                finding["id"],
                finding["severity"],
                finding["title"],
                finding["category"],
                finding["status"],
                finding["confidence"],
                finding["affected_location"],
                finding.get("assignee_id") or "",
                finding.get("due_at") or "",
                ";".join(finding.get("cwe_ids", [])),
                ";".join(finding.get("standard_refs", [])),
                finding.get("first_seen") or "",
                finding.get("last_seen") or "",
                remediations[-1]["status"] if remediations else "",
                retests[-1]["status"] if retests else "",
            ]
        )
    return output.getvalue()


def generate_report(
    session: Session, *, tenant_id: str, scan_id: str, report_format: str
) -> Report:
    document = build_document(session, tenant_id=tenant_id, scan_id=scan_id)
    if report_format == "json":
        content = json.dumps(document, indent=2, sort_keys=True)
        content_bytes = content.encode("utf-8")
    elif report_format == "html":
        content = render_html(document)
        content_bytes = content.encode("utf-8")
    elif report_format == "sarif":
        content = render_sarif(document)
        content_bytes = content.encode("utf-8")
    elif report_format == "csv":
        content = render_csv(document)
        content_bytes = content.encode("utf-8")
    elif report_format == "pdf":
        from sentriqon_api.scanning.pdf import render_pdf  # noqa: PLC0415 - lazy: only for pdf

        pdf_bytes = render_pdf(document)
        content = pdf_bytes.decode("latin-1")
        content_bytes = pdf_bytes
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
        sha256=hashlib.sha256(content_bytes).hexdigest(),
    )
    session.add(report)
    session.flush()
    return report
