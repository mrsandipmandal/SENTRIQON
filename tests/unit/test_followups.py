"""Unit tests for the 10 follow-up improvements."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "apps" / "mcp-server"))

from sentriqon_mcp import agent, cli, doctor, setup, update, workflow  # noqa: E402

from sentriqon_api import config as config_mod  # noqa: E402
from sentriqon_api.db.base import Base  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.models import (  # noqa: E402
    Approval,
    AuditEvent,
    Finding,
    Report,
    Scan,
    ScanPlan,
    Scope,
    Target,
    Tenant,
)
from sentriqon_api.db.session import make_engine, make_session_factory  # noqa: E402
from sentriqon_api.mcp.contracts import (  # noqa: E402
    FindingsListInput,
    ScanPlansListInput,
    ScopesListInput,
)
from sentriqon_api.scanning.availability_http import HttpAvailabilityTransport  # noqa: E402
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard  # noqa: E402


def _load_script(name: str, filename: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- 1. MCP read-only list tools ------------------------------------------- #


def test_mcp_list_tools_are_listed_and_reject_extra_fields() -> None:
    import server as mcp_server

    listing = mcp_server.handle({"method": "tools/list", "id": 1}, "ten_x", "tester")
    assert listing is not None
    names = {tool["name"] for tool in listing["result"]["tools"]}
    assert {
        "sentriqon_targets_list",
        "sentriqon_scopes_list",
        "sentriqon_scan_plans_list",
        "sentriqon_findings_list",
        "sentriqon_reports_list",
        "sentriqon_audit_list",
    } <= names

    with pytest.raises(ValidationError):
        ScopesListInput(target_id="tgt_1", url="https://x")
    with pytest.raises(ValidationError):
        FindingsListInput(scan_id="scn_1", command="nmap")
    with pytest.raises(ValidationError):
        ScanPlansListInput(status="approved", target_id="tgt_1")


def test_mcp_read_tools_return_tenant_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import server as mcp_server

    db_url = f"sqlite:///{tmp_path / 'mcp-lists.db'}"
    monkeypatch.setenv("SENTRIQON_DATABASE_URL", db_url)
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    engine = make_engine(db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            tenant = Tenant(name="MCP", slug="mcp-lists")
            session.add(tenant)
            session.flush()
            future = datetime.now(UTC) + timedelta(days=7)
            target = Target(
                tenant_id=tenant.id,
                kind="web",
                value="https://app.example.test",
                verification_status="verified",
                verification_token="tok",  # noqa: S106 - test fixture token
            )
            session.add(target)
            session.flush()
            session.add(
                Scope(
                    tenant_id=tenant.id,
                    target_id=target.id,
                    hosts=["app.example.test"],
                    url_prefixes=["https://app.example.test/"],
                    ports=[443],
                    environment="staging",
                    exclusions=[],
                    allowed_test_categories=[],
                    max_requests_per_second=2,
                    max_concurrency=1,
                    max_duration_seconds=60,
                    approver_id="lead",
                    expires_at=future,
                    status="active",
                )
            )
            plan = ScanPlan(
                tenant_id=tenant.id,
                target_id=target.id,
                scope_id="scp_seed",
                profile="passive",
                environment="staging",
                adapter_ids=[],
                artifact_ids=[],
                status="approved",
            )
            session.add(plan)
            session.add(
                Finding(
                    tenant_id=tenant.id,
                    scan_id="scn_seed",
                    target_id=target.id,
                    fingerprint="fp_mcp",
                    title="Seed finding",
                    category="web",
                    severity="high",
                    confidence="high",
                    affected_location="https://app.example.test/x",
                    description="seed",
                    cwe_ids=[],
                    standard_refs=[],
                )
            )
            session.add(
                AuditEvent(
                    tenant_id=tenant.id,
                    actor="tester",
                    action="scan.start",
                    object_type="scan",
                    object_id="scn_seed",
                    detail={"ok": True},
                )
            )
            session.add(
                Report(
                    tenant_id=tenant.id,
                    scan_id="scn_seed",
                    format="json",
                    status="ready",
                    content="{}",
                    sha256="abc123",
                )
            )
            other = Tenant(name="Other", slug="other-mcp-lists")
            session.add(other)
            session.flush()
            other_tenant_id = other.id
            session.commit()
            tenant_id = tenant.id
    finally:
        engine.dispose()

    def call(name: str, arguments: dict[str, Any], who: str = tenant_id) -> dict[str, Any]:
        response = mcp_server.handle(
            {
                "method": "tools/call",
                "id": 5,
                "params": {"name": name, "arguments": arguments},
            },
            who,
            "tester",
        )
        assert response is not None
        assert response["result"]["isError"] is False, response
        return dict(response["result"]["structuredContent"])

    assert call("sentriqon_targets_list", {})["targets"][0]["target_id"].startswith("tgt_")
    assert call("sentriqon_scopes_list", {})["scopes"][0]["hosts"] == ["app.example.test"]
    assert call("sentriqon_scopes_list", {"target_id": "tgt_missing"})["scopes"] == []
    assert call("sentriqon_scan_plans_list", {"status": "approved"})["plans"][0]["plan_id"]
    findings = call("sentriqon_findings_list", {"severity": "high"})["findings"]
    assert findings[0]["title"] == "Seed finding"
    reports = call("sentriqon_reports_list", {"scan_id": "scn_seed"})["reports"]
    assert reports[0]["format"] == "json"
    assert reports[0]["sha256"] == "abc123"
    events = call("sentriqon_audit_list", {"limit": 10})["events"]
    assert events[0]["action"] == "scan.start"

    # Tenant isolation: another tenant sees no rows through any read tool.
    assert call("sentriqon_targets_list", {}, other_tenant_id)["targets"] == []
    assert call("sentriqon_scopes_list", {}, other_tenant_id)["scopes"] == []
    assert call("sentriqon_scan_plans_list", {}, other_tenant_id)["plans"] == []
    assert call("sentriqon_findings_list", {}, other_tenant_id)["findings"] == []
    assert call("sentriqon_reports_list", {}, other_tenant_id)["reports"] == []
    assert call("sentriqon_audit_list", {}, other_tenant_id)["events"] == []

    # Extra arguments are refused by the tool contract.
    rejected = mcp_server.handle(
        {
            "method": "tools/call",
            "id": 6,
            "params": {
                "name": "sentriqon_findings_list",
                "arguments": {"scan_id": "scn_seed", "command": "nmap"},
            },
        },
        tenant_id,
        "tester",
    )
    assert rejected is not None
    assert rejected["result"]["isError"] is True


# --- 2. doctor, update --check, SQLite backup ------------------------------ #


def test_mcp_stdio_tools_call_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import server as mcp_server

    db_url = f"sqlite:///{tmp_path / 'mcp-stdio.db'}"
    monkeypatch.setenv("SENTRIQON_DATABASE_URL", db_url)
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    engine = make_engine(db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            tenant = Tenant(name="Stdio", slug="stdio-mcp")
            session.add(tenant)
            session.flush()
            session.add(
                AuditEvent(
                    tenant_id=tenant.id,
                    actor="tester",
                    action="scan.start",
                    object_type="scan",
                    object_id="scn_seed",
                    detail={"ok": True},
                )
            )
            session.commit()
            tenant_id = tenant.id
    finally:
        engine.dispose()

    read_tools = [
        "sentriqon_targets_list",
        "sentriqon_scopes_list",
        "sentriqon_scan_plans_list",
        "sentriqon_findings_list",
        "sentriqon_reports_list",
        "sentriqon_audit_list",
    ]
    requests: list[dict[str, Any]] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": mcp_server.PROTOCOL_VERSION},
        },
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    for index, name in enumerate(read_tools, start=3):
        requests.append(
            {
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {"name": name, "arguments": {}},
            }
        )
    requests.append(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "sentriqon_findings_list",
                "arguments": {"scan_id": "scn_seed", "command": "nmap"},
            },
        }
    )
    monkeypatch.setenv("SENTRIQON_TENANT_ID", tenant_id)
    monkeypatch.setattr(
        sys, "stdin", io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    )

    assert mcp_server.main([]) == 0
    responses = {
        item["id"]: item
        for item in (json.loads(line) for line in capsys.readouterr().out.splitlines() if line)
    }
    assert responses[1]["result"]["serverInfo"]["name"] == "sentriqon"
    listed = {tool["name"] for tool in responses[2]["result"]["tools"]}
    assert set(read_tools) <= listed
    for index, _name in enumerate(read_tools, start=3):
        result = responses[index]["result"]
        assert result["isError"] is False, responses[index]
        assert isinstance(result["structuredContent"], dict)
    assert responses[8]["result"]["structuredContent"]["events"][0]["action"] == "scan.start"
    assert responses[9]["result"]["isError"] is True


def test_doctor_update_check_and_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config_dir = tmp_path / "config"
    db_path = tmp_path / "data" / "sentriqon.db"
    artifacts_dir = tmp_path / "artifacts"
    monkeypatch.setattr(setup, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(setup, "CONFIG_FILE", config_dir / ".env")
    monkeypatch.setattr(setup, "DEFAULT_DB", db_path)
    monkeypatch.setattr(setup, "DEFAULT_ARTIFACTS", artifacts_dir)
    monkeypatch.setattr(config_mod, "CONFIG_FILE", config_dir / ".env")
    assert (
        setup.main(
            [
                "--tenant",
                "Acme",
                "--slug",
                "acme",
                "--email",
                "admin@acme.test",
                "--name",
                "Acme Admin",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert doctor.main([]) == 0
    out = capsys.readouterr().out
    assert "ok:   config file" in out
    assert "ok:   database schema is current" in out
    assert "ok:   artifact dir is writable" in out

    assert update.main(["--check"]) == 0
    check_out = capsys.readouterr().out
    assert "up to date" in check_out

    assert update.main([]) == 0
    update_out = capsys.readouterr().out
    assert "database updated" in update_out
    assert "backup:" in update_out
    assert list(db_path.parent.glob("sentriqon.db.bak-*"))


# --- 4. agent enroll CLI ---------------------------------------------------- #


def test_agent_enroll_cli_writes_private_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[str, str, str, dict[str, object]]] = []

    def fake_post(api_base: str, api_key: str, path: str, payload: dict[str, object]) -> dict:
        calls.append((api_base, api_key, path, payload))
        return {"api_key": "sq_agent", "tenant_id": "ten_1", "role": "security_analyst"}

    monkeypatch.setattr(agent, "_post_json", fake_post)
    output = tmp_path / "config" / "agent.env"
    assert (
        agent.main(
            [
                "enroll",
                "--api-base",
                "http://127.0.0.1:8000",
                "--api-key",
                "sq_admin",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    assert calls == [
        (
            "http://127.0.0.1:8000",
            "sq_admin",
            "/api/v1/tenant/agent-enroll",
            {"role": "security_analyst"},
        )
    ]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert stat.S_IMODE(output.parent.stat().st_mode) == 0o700
    text = output.read_text()
    assert "SENTRIQON_API_KEY=sq_agent" in text
    assert "SENTRIQON_TENANT_ID=ten_1" in text
    assert "SENTRIQON_API_KEY" not in capsys.readouterr().out

    assert agent.main(["enroll", "--api-key", "sq_admin", "--output", str(output)]) == 2
    assert len(calls) == 1
    assert output.read_text() == text
    monkeypatch.delenv("SENTRIQON_API_KEY", raising=False)
    assert agent.main(["enroll", "--output", str(tmp_path / "other.env")]) == 2
    assert len(calls) == 1
    with pytest.raises(SystemExit) as exc:
        agent.main(
            [
                "enroll",
                "--api-key",
                "sq_admin",
                "--role",
                "tenant_admin",
                "--output",
                str(tmp_path / "role.env"),
            ]
        )
    assert exc.value.code == 2
    assert len(calls) == 1


def test_agent_write_preserves_existing_parent_mode(tmp_path: Path) -> None:
    parent = tmp_path / "existing"
    parent.mkdir()
    os.chmod(parent, 0o750)  # noqa: S103 - test checks existing parent mode is kept
    output = parent / "agent.env"
    agent.write_agent_file(
        output,
        api_base="http://127.0.0.1:8000",
        api_key="sq_x",
        tenant_id="ten_x",
    )
    assert stat.S_IMODE(parent.stat().st_mode) == 0o750
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


# --- 7. live bounded availability HTTP transport --------------------------- #


def test_availability_http_transport_bounds_and_redirect_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib name
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
                return
            body = b"hello"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    monkeypatch.setattr(
        "sentriqon_api.scanning.egress.ip_is_blocked",
        lambda _ip, *, allow_private: False,
    )
    guard = EgressGuard(
        allowed_hosts=frozenset({"127.0.0.1"}),
        url_prefixes=(),
        allowed_ports=frozenset({port}),
        allow_private=True,
        resolver=lambda _h: ["127.0.0.1"],
    )
    transport = HttpAvailabilityTransport(guard, timeout_seconds=2)
    try:
        result = transport(f"http://127.0.0.1:{port}/ok")
        assert result.status_code == 200
        assert result.bytes_received == 5

        with pytest.raises(EgressDenied) as redirect_exc:
            transport(f"http://127.0.0.1:{port}/redirect")
        assert redirect_exc.value.code == "redirect_not_followed"

        with pytest.raises(EgressDenied) as ws_exc:
            transport(f"ws://127.0.0.1:{port}/ok")
        assert ws_exc.value.code == "scheme_not_allowed"

        out_of_scope = EgressGuard(
            allowed_hosts=frozenset({"other.example.test"}),
            url_prefixes=(),
            allowed_ports=frozenset({port}),
        )
        with pytest.raises(EgressDenied) as scope_exc:
            HttpAvailabilityTransport(out_of_scope)(f"http://127.0.0.1:{port}/ok")
        assert scope_exc.value.code == "host_not_in_scope"
    finally:
        server.shutdown()
        server.server_close()


# --- 8. CLI workflow commands ---------------------------------------------- #


def test_workflow_commands_use_rest_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SENTRIQON_API_KEY", "sq_test")
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def fake_request(
        method: str, path: str, *, body: dict[str, Any] | None = None
    ) -> tuple[int, bytes]:
        calls.append((method, path, body))
        if method == "POST" and path == "/api/v1/reports":
            return 201, b'{"id": "rpt_1"}'
        if method == "GET" and path == "/api/v1/reports/rpt_1":
            return 200, b"PDFDATA"
        return 200, b'{"ok": true}'

    monkeypatch.setattr(workflow, "_request", fake_request)

    assert workflow.main(["findings", "list", "--severity", "high"]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True}
    assert calls[-1] == ("GET", "/api/v1/findings?severity=high", None)

    assert workflow.main(["scans", "status", "scn_1"]) == 0
    capsys.readouterr()
    assert calls[-1] == ("GET", "/api/v1/scans/scn_1", None)

    assert (
        workflow.main(
            [
                "scan",
                "start",
                "--plan-id",
                "pln_1",
                "--approval-id",
                "apr_1",
                "--idempotency-key",
                "k1",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert calls[-1] == (
        "POST",
        "/api/v1/scans",
        {"plan_id": "pln_1", "approval_id": "apr_1", "idempotency_key": "k1"},
    )

    out = tmp_path / "report.pdf"
    assert workflow.main(["report", "scn_1", "--format", "pdf", "--output", str(out)]) == 0
    capsys.readouterr()
    assert out.read_bytes() == b"PDFDATA"
    assert calls[-2] == ("POST", "/api/v1/reports", {"scan_id": "scn_1", "format": "pdf"})


def test_workflow_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTRIQON_API_KEY", raising=False)
    assert workflow.main(["findings", "list"]) == 2


def test_workflow_rejects_non_http_api_base(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRIQON_API_KEY", "sq_test")
    monkeypatch.setenv("SENTRIQON_API_URL", "file:///tmp/not-the-api")
    assert workflow.main(["findings", "list"]) == 2


def test_cli_dispatches_new_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(doctor, "main", lambda argv: (seen.append(list(argv or [])), 0)[1])
    monkeypatch.setattr(workflow, "main", lambda argv: (seen.append(list(argv or [])), 0)[1])
    assert cli.main(["doctor"]) == 0
    assert cli.main(["findings", "list"]) == 0
    assert seen == [[], ["findings", "list"]]


# --- 5. cross-scan diff service (endpoint tested in integration) ----------- #


def test_finding_diff_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sentriqon_api.services import findings as findings_service

    db_url = f"sqlite:///{tmp_path / 'diff.db'}"
    engine = make_engine(db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            tenant = Tenant(name="Diff", slug="diff-svc")
            session.add(tenant)
            session.flush()
            session.add(
                Scan(
                    id="scn_base",
                    tenant_id=tenant.id,
                    plan_id="pln_1",
                    approval_id="apr_1",
                    idempotency_key="base",
                )
            )
            session.add(
                Scan(
                    id="scn_new",
                    tenant_id=tenant.id,
                    plan_id="pln_1",
                    approval_id="apr_1",
                    idempotency_key="new",
                )
            )
            for scan_id, fp in (
                ("scn_base", "a"),
                ("scn_base", "b"),
                ("scn_new", "a"),
                ("scn_new", "c"),
            ):
                session.add(
                    Finding(
                        tenant_id=tenant.id,
                        scan_id=scan_id,
                        target_id="tgt_1",
                        fingerprint=fp,
                        title=fp,
                        category="web",
                        severity="high",
                        confidence="high",
                        affected_location="https://x",
                        description="d",
                        cwe_ids=[],
                        standard_refs=[],
                    )
                )
            session.commit()
            diff = findings_service.diff_scans(
                session, tenant_id=tenant.id, base_scan_id="scn_base", new_scan_id="scn_new"
            )
            assert {f.fingerprint for f in diff["new"]} == {"c"}
            assert {f.fingerprint for f in diff["fixed"]} == {"b"}
            assert {f.fingerprint for f in diff["persisting"]} == {"a"}
    finally:
        engine.dispose()


# --- 6. scope dry-run service ---------------------------------------------- #


def test_scope_check_service_with_injected_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentriqon_api.services import scopes as scopes_service

    db_url = f"sqlite:///{tmp_path / 'scope-check.db'}"
    engine = make_engine(db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            tenant = Tenant(name="Scope", slug="scope-svc")
            session.add(tenant)
            session.flush()
            future = datetime.now(UTC) + timedelta(days=7)
            session.add(
                Scope(
                    tenant_id=tenant.id,
                    target_id="tgt_1",
                    hosts=["app.example.test"],
                    url_prefixes=[],
                    ports=[443],
                    environment="staging",
                    exclusions=[],
                    allowed_test_categories=[],
                    max_requests_per_second=2,
                    max_concurrency=1,
                    max_duration_seconds=60,
                    approver_id="lead",
                    expires_at=future,
                    status="active",
                )
            )
            session.commit()
            allowed = scopes_service.check_scope_url(
                session,
                tenant_id=tenant.id,
                url="https://app.example.test/",
                resolver=lambda _h: ["93.184.216.34"],
            )
            assert allowed["allowed"] is True
            denied = scopes_service.check_scope_url(
                session,
                tenant_id=tenant.id,
                url="https://evil.example.test/",
                resolver=lambda _h: ["93.184.216.34"],
            )
            assert denied["allowed"] is False
            assert denied["code"] == "host_not_in_scope"
    finally:
        engine.dispose()


# --- 10. scheduled scan queue script -------------------------------------- #


def test_scheduled_scan_script_is_idempotent_per_day(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sentriqon_api.services import approvals, scopes, targets
    from sentriqon_api.services.identity import bootstrap_admin
    from sentriqon_api.services.scopes import attach_authorization

    db_url = f"sqlite:///{tmp_path / 'sched.db'}"
    artifacts = tmp_path / "artifacts"
    monkeypatch.setenv("SENTRIQON_DATABASE_URL", db_url)
    monkeypatch.setenv("SENTRIQON_ARTIFACT_DIR", str(artifacts))
    upgrade_head(db_url)
    engine = make_engine(db_url)
    factory = make_session_factory(engine)
    future = datetime.now(UTC) + timedelta(days=7)
    try:
        with factory() as session:
            tenant, _ = bootstrap_admin(
                session,
                tenant_name="Sched",
                slug="sched",
                email="admin@sched.test",
                display_name="Sched Admin",
            )
            target = targets.register_target(
                session, tenant_id=tenant.id, kind="web", value="https://app.sched.test"
            )
            targets.verify_target(
                session,
                tenant_id=tenant.id,
                target_id=target.id,
                observed_token=target.verification_token,
            )
            scope = scopes.create_scope(
                session,
                tenant_id=tenant.id,
                target_id=target.id,
                hosts=["app.sched.test"],
                url_prefixes=["https://app.sched.test/"],
                ports=[443],
                environment="staging",
                exclusions=[],
                allowed_test_categories=[],
                max_requests_per_second=2,
                max_concurrency=1,
                max_duration_seconds=600,
                approver_id="lead",
                expires_at=future,
            )
            attach_authorization(
                session,
                tenant_id=tenant.id,
                target_id=target.id,
                evidence_ref="sow://sched",
                expires_at=future,
            )
            plan = approvals.create_plan(
                session,
                tenant_id=tenant.id,
                target_id=target.id,
                scope_id=scope.id,
                profile="passive",
                environment="staging",
            )
            approvals.approve_plan(
                session,
                tenant_id=tenant.id,
                plan_id=plan.id,
                approver_id="lead",
                expires_at=future,
            )
            session.commit()
            tenant_id = tenant.id
            plan_id = plan.id
    finally:
        engine.dispose()

    script = _load_script("sentriqon_run_scheduled_scans", "run_scheduled_scans.py")
    assert script.main(["--period-key", "bad key"]) == 2
    capsys.readouterr()
    assert script.main(["--tenant-id", tenant_id, "--period-key", "2026-12-28"]) == 0
    first = capsys.readouterr().out
    assert "created=true" in first
    assert script.main(["--tenant-id", tenant_id, "--period-key", "2026-12-28"]) == 0
    second = capsys.readouterr().out
    assert "created=false" in second

    # The hourly timer is safe: the same period key returns the same scan,
    # and the next UTC day creates a new scan.
    assert script.main(["--tenant-id", tenant_id, "--period-key", "2026-12-29"]) == 0
    next_day = capsys.readouterr().out
    assert "created=true" in next_day

    engine = make_engine(db_url)
    factory = make_session_factory(engine)
    try:
        with factory() as session:
            rows = list(session.scalars(select(Scan).order_by(Scan.idempotency_key)))
            assert len(rows) == 2
            assert {row.plan_id for row in rows} == {plan_id}
            assert all(row.idempotency_key.startswith("schedule:") for row in rows)
            assert {row.status for row in rows} == {"queued"}
            approval_record = session.scalar(
                select(Approval).where(Approval.tenant_id == tenant_id)
            )
            assert approval_record is not None
            approval_record.expires_at = datetime.now(UTC) - timedelta(hours=1)
            session.commit()

        # The next day with a lapsed approval is skipped, not queued.
        assert script.main(["--tenant-id", tenant_id, "--period-key", "2026-12-30"]) == 0
        skipped = capsys.readouterr().out
        assert "skipped=no_valid_approval" in skipped
        with factory() as session:
            assert len(list(session.scalars(select(Scan)))) == 2
    finally:
        engine.dispose()
