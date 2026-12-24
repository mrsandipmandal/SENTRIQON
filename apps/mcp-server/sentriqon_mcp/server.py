"""MCP server for Sentriqon (spec §7, §21).

A stdio JSON-RPC 2.0 server. Methods:

- ``initialize`` — handshake, returns protocolVersion and tool list.
- ``tools/list`` — the six tools from ``sentriqon_api.mcp.contracts``.
- ``tools/call`` — execute one tool against a Session.

The server never scans. It calls the same service layer the REST API
uses, with the same gate, tenant filter, and audit record. A tool that
would start a scan still needs an approved plan and approval; the server
adds no shortcut. Secrets are never accepted as tool arguments (only
profile IDs); see ``security/secrets.py``.

Run: ``uv run python apps/mcp-server/server.py``
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__ as _VERSION

# When installed as a package, sentriqon_api is already importable.
# When run from a source checkout, add apps/api to sys.path.
try:
    import sentriqon_api  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

from sentriqon_api.mcp.contracts import (  # noqa: E402
    QuotaStatusOutput,
    RemediationGenerateInput,
    RemediationGenerateOutput,
    ReportGenerateInput,
    RetestCreateInput,
    ScanStartInput,
    ThreatLookupInput,
    ThreatLookupOutput,
    ThreatMatchOutput,
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "sentriqon"
SERVER_VERSION = _VERSION

TOOLS: list[dict[str, Any]] = [
    {
        "name": "sentriqon_scan_start",
        "description": (
            "Start a scan from an approved plan and approval. IDs only; "
            "the gate in services/scans.py decides."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["plan_id", "approval_id", "idempotency_key"],
            "properties": {
                "plan_id": {"type": "string"},
                "approval_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sentriqon_threat_lookup",
        "description": "Saved-record threat lookup for one finding. IDs only.",
        "inputSchema": {
            "type": "object",
            "required": ["finding_id"],
            "properties": {
                "finding_id": {"type": "string"},
                "threat_artifact_id": {"type": "string"},
                "sbom_artifact_id": {"type": "string"},
                "artifact_id": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sentriqon_remediation_generate",
        "description": "Draft a remediation note for one finding. No deploy.",
        "inputSchema": {
            "type": "object",
            "required": ["finding_id"],
            "properties": {
                "finding_id": {"type": "string"},
                "threat_artifact_id": {"type": "string"},
                "sbom_artifact_id": {"type": "string"},
                "artifact_id": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sentriqon_retest_create",
        "description": "Request a retest for one finding. IDs and build_ref only.",
        "inputSchema": {
            "type": "object",
            "required": ["finding_id", "build_ref"],
            "properties": {
                "finding_id": {"type": "string"},
                "build_ref": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sentriqon_report_generate",
        "description": "Generate a json/html/sarif/csv/pdf report for one scan.",
        "inputSchema": {
            "type": "object",
            "required": ["scan_id"],
            "properties": {
                "scan_id": {"type": "string"},
                "format": {
                    "type": "string",
                    "enum": ["json", "html", "sarif", "csv", "pdf"],
                    "default": "json",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sentriqon_quota_status",
        "description": "Read-only monthly and per-minute quota view for this tenant.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sentriqon_billing_summary",
        "description": "Read-only invoice list for this tenant. No charge, no payment.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _session_and_principal(tenant_id: str, actor: str):
    from sentriqon_api.config import load_settings
    from sentriqon_api.db.session import make_engine, make_session_factory

    settings = load_settings()
    factory = make_session_factory(make_engine(settings.database_url))
    return factory(), tenant_id, actor


class _TenantBoundSession:
    """Wrap a session so its tenant is bound before the first query.

    The MCP transport has no API key: tenant and actor come from the
    server environment (set by the operator who launches it). Binding
    the tenant here matters for PostgreSQL RLS (ADR-0021/0022): the
    first service query must already run under
    ``app.current_tenant``. The service-layer tenant filter stays in
    force underneath; this adds the database-level binding.
    """

    def __init__(self, session, tenant_id: str) -> None:  # noqa: ANN001 - session type is SQLAlchemy's
        from sentriqon_api.db.session import set_tenant

        set_tenant(session, tenant_id)
        self._session = session

    def __getattr__(self, name: str):
        return getattr(self._session, name)


def _call_tool(name: str, arguments: dict[str, Any], tenant_id: str, actor: str) -> dict[str, Any]:
    session, tid, who = _session_and_principal(tenant_id, actor)
    session = _TenantBoundSession(session, tid)  # type: ignore[assignment]
    try:
        if name == "sentriqon_scan_start":
            from sentriqon_api.services import scans as scans_service

            inp = ScanStartInput.model_validate(arguments)
            scan, created = scans_service.start_scan(
                session,
                tenant_id=tid,
                plan_id=inp.plan_id,
                approval_id=inp.approval_id,
                idempotency_key=inp.idempotency_key,
                actor=who,
            )
            session.commit()
            return {
                "scan_id": scan.id,
                "status": scan.status,
                "plan_id": scan.plan_id,
                "created": created,
            }
        if name == "sentriqon_threat_lookup":
            from sentriqon_api.services import threats as threats_service

            inp = ThreatLookupInput.model_validate(arguments)
            _finding, matches = threats_service.lookup_for_finding(
                session,
                tenant_id=tid,
                finding_id=inp.finding_id,
                threat_artifact_id=inp.threat_artifact_id,
                sbom_artifact_id=inp.sbom_artifact_id,
                artifact_id=inp.artifact_id,
            )
            return ThreatLookupOutput(
                finding_id=inp.finding_id,
                matches=[
                    ThreatMatchOutput.model_validate(threats_service.match_view(m)) for m in matches
                ],
                note=threats_service.NOTE,
            ).model_dump()
        if name == "sentriqon_remediation_generate":
            from sentriqon_api.services import threats as threats_service

            rem_inp = RemediationGenerateInput.model_validate(arguments)
            draft = threats_service.draft_for(
                session,
                tenant_id=tid,
                finding_id=rem_inp.finding_id,
                threat_artifact_id=rem_inp.threat_artifact_id,
                sbom_artifact_id=rem_inp.sbom_artifact_id,
                artifact_id=rem_inp.artifact_id,
            )
            return RemediationGenerateOutput.model_validate(
                {**asdict(draft), "note": threats_service.NOTE}
            ).model_dump()
        if name == "sentriqon_retest_create":
            from sentriqon_api.services import findings as findings_service

            inp = RetestCreateInput.model_validate(arguments)
            retest = findings_service.request_retest(
                session,
                tenant_id=tid,
                finding_id=inp.finding_id,
                actor=who,
                build_ref=inp.build_ref,
            )
            session.commit()
            return {
                "retest_id": retest.id,
                "finding_id": inp.finding_id,
                "status": retest.status,
                "build_ref": retest.build_ref,
                "note": "Retest requested. Runs later through the normal gate.",
            }
        if name == "sentriqon_report_generate":
            from sentriqon_api.scanning import reports as reports_service

            inp = ReportGenerateInput.model_validate(arguments)
            report = reports_service.generate_report(
                session,
                tenant_id=tid,
                scan_id=inp.scan_id,
                report_format=inp.format,
            )
            session.commit()
            return {
                "report_id": report.id,
                "scan_id": report.scan_id,
                "format": report.format,
                "status": report.status,
                "sha256": report.sha256,
            }
        if name == "sentriqon_quota_status":
            from sentriqon_api.services import quotas as quotas_service

            status = quotas_service.quota_status(session, tenant_id=tid)
            return QuotaStatusOutput.model_validate(status).model_dump()
        if name == "sentriqon_billing_summary":
            from sentriqon_api.services import billing as billing_service

            invoices = billing_service.list_invoices(session, tenant_id=tid)
            return {
                "invoices": [billing_service.invoice_view(session, item) for item in invoices],
                "note": "Ledger only. No provider charge; payments are records.",
            }
        raise ValueError(f"unknown tool: {name}")
    finally:
        session.close()


def handle(request: dict[str, Any], tenant_id: str, actor: str) -> dict[str, Any] | None:
    method = request.get("method", "")
    req_id = request.get("id")
    params = request.get("params") or {}
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": PROTOCOL_VERSION,
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "capabilities": {"tools": {}},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            content = _call_tool(name, arguments, tenant_id, actor)
            result = {
                "content": [{"type": "text", "text": json.dumps(content, sort_keys=True)}],
                "structuredContent": content,
                "isError": False,
            }
        except Exception as exc:  # noqa: BLE001 - MCP error surface
            result = {
                "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                "isError": True,
            }
    elif method == "notifications/initialized":
        return None
    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def main(argv: list[str] | None = None) -> int:
    import argparse
    import os

    parser = argparse.ArgumentParser(prog="sentriqon mcp", add_help=False)
    parser.add_argument("-v", "--version", action="store_true")
    args, _ = parser.parse_known_args(argv)
    if args.version:
        print(f"sentriqon mcp {_VERSION}")
        return 0

    from sentriqon_api.config import load_settings

    settings = load_settings()
    tenant_id = settings.tenant_id or os.environ.get("SENTRIQON_TENANT_ID", "")
    actor = os.environ.get("SENTRIQON_ACTOR", "mcp")
    if not tenant_id:
        print("SENTRIQON_TENANT_ID is required", file=sys.stderr)
        return 2
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            print(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"parse error: {exc}"},
                    }
                ),
                flush=True,
            )
            continue
        response = handle(request, tenant_id, actor)
        if response is not None:
            print(json.dumps(response), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
