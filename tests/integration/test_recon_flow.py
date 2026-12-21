"""Recon/discovery adapters through the scan-plan flow: plan -> approve -> queue -> worker."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.models import Finding, Tenant, ToolRun
from sentriqon_api.scanning.adapters._discovery import DISCOVERY_WORDLIST
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.sandbox import SandboxResult
from sentriqon_api.scanning.worker import run_scan
from sentriqon_api.services import approvals, scopes, targets
from sentriqon_api.services.scans import start_scan
from sentriqon_api.services.scopes import attach_authorization
from tests.integration.test_api_flow import _create_scope, _register_verified_target

RECON_ADAPTERS = ["subfinder", "httpx", "naabu", "katana"]
DISCOVERY_ADAPTERS = ["nikto", "whatweb", "ffuf", "gobuster"]
_VERSIONS = {
    "subfinder": "2.6.6",
    "httpx": "1.6.9",
    "naabu": "2.3.1",
    "katana": "1.1.0",
    "nikto": "2.5.0",
    "whatweb": "0.5.5",
    "ffuf": "2.1.0",
    "gobuster": "3.6",
}


def _future(days: int = 7) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.lab.test"}),
        url_prefixes=("https://app.lab.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


_REPORTS: dict[str, str] = {
    "subfinder": '{"host":"app.lab.test","source":"lab-fixture"}\n',
    "httpx": '{"url":"https://app.lab.test/","status_code":200,"title":"Lab"}\n',
    "naabu": '{"host":"app.lab.test","port":443,"protocol":"tcp"}\n',
    "katana": (
        '{"request":{"method":"GET","endpoint":"https://app.lab.test/login"},'
        '"response":{"status_code":200}}\n'
    ),
    "nikto": (
        '{"vulnerabilities":[{"id":"999","method":"GET","url":"/admin/",'
        '"msg":"Admin panel exposed"}]}'
    ),
    "whatweb": (
        '[{"target":"https://app.lab.test/","plugins":{"Nginx":{"version":["1.24"]},"PHP":{}}}]'
    ),
    "ffuf": '{"results":[{"url":"https://app.lab.test/admin","status":301,"length":0}]}',
    "gobuster": "login                (Status: 200) [Size: 2]\n",
}


def _output_flag(argv: list[str]) -> str:
    for flag in ("-o", "--output", "-output", "--log-json"):
        if flag in argv:
            return argv[argv.index(flag) + 1]
    raise AssertionError(f"no output flag in {argv}")


def _fake_tools(
    monkeypatch: pytest.MonkeyPatch,
    *,
    missing: set[str] | None = None,
    seen: list[tuple[list[str], dict]] | None = None,
) -> None:
    """Pin the recon/discovery tools, treating ``missing`` ids as not installed."""
    absent = missing or set()

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status",
        lambda pid: (None, None) if pid in absent else (f"/usr/bin/{pid}", _VERSIONS[pid]),
    )

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        if seen is not None:
            seen.append((list(argv), dict(kwargs)))
        out = _output_flag(argv)
        Path(out).write_text(_REPORTS[Path(argv[0]).name], encoding="utf-8")
        return SandboxResult(0, "", "", False)

    monkeypatch.setattr("sentriqon_api.scanning.adapters._recon.run_sandboxed", fake_run)


def _queue_scan(
    session: Session,
    tenant_id: str,
    adapter_ids: list[str],
    *,
    idempotency_key: str,
) -> str:
    """Create target, scope, authorization, plan, approval and queue one scan."""
    target = targets.register_target(
        session, tenant_id=tenant_id, kind="web", value="https://app.lab.test"
    )
    targets.verify_target(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        observed_token=target.verification_token,
    )
    scope = scopes.create_scope(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        hosts=["app.lab.test"],
        url_prefixes=["https://app.lab.test/"],
        ports=[443],
        environment="lab",
        exclusions=[],
        allowed_test_categories=["web"],
        max_requests_per_second=2,
        max_concurrency=1,
        max_duration_seconds=300,
        approver_id="lead",
        expires_at=_future(),
    )
    attach_authorization(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        evidence_ref="lab://authorization",
        expires_at=_future(30),
    )
    plan = approvals.create_plan(
        session,
        tenant_id=tenant_id,
        target_id=target.id,
        scope_id=scope.id,
        profile="safe_active",
        environment="lab",
        adapter_ids=adapter_ids,
    )
    approval = approvals.approve_plan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approver_id="lead",
        expires_at=_future(),
    )
    scan, _ = start_scan(
        session,
        tenant_id=tenant_id,
        plan_id=plan.id,
        approval_id=approval.id,
        idempotency_key=idempotency_key,
        actor="analyst",
    )
    session.commit()
    return scan.id


def _tool_runs(session: Session, scan_id: str) -> dict[str, ToolRun]:
    return {
        run.plugin_id: run
        for run in session.scalars(select(ToolRun).where(ToolRun.scan_id == scan_id))
    }


def _scan_findings(session: Session, scan_id: str) -> list[Finding]:
    return list(session.scalars(select(Finding).where(Finding.scan_id == scan_id)))


@pytest.mark.parametrize("adapter_ids", [RECON_ADAPTERS, DISCOVERY_ADAPTERS])
def test_plan_api_accepts_recon_and_discovery_adapters(
    client: TestClient, adapter_ids: list[str]
) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    created = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": adapter_ids,
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["adapter_ids"] == adapter_ids
    assert created.json()["status"] == "awaiting_approval"


def test_plan_api_rejects_unknown_adapter(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)
    bad = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": ["not-a-real-adapter"],
        },
    )
    assert bad.status_code == 400, bad.text
    assert "unknown_adapter" in bad.text


def test_worker_runs_only_the_recon_adapters_selected_by_the_plan(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, _ = admin
    _fake_tools(monkeypatch)

    with session_factory() as session:
        scan_id = _queue_scan(session, tenant.id, RECON_ADAPTERS, idempotency_key="recon-1")
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"
        runs = _tool_runs(session, scan_id)
        assert set(runs) == set(RECON_ADAPTERS)
        assert all(run.status == "completed" for run in runs.values())

        findings = _scan_findings(session, scan_id)
        assert {finding.category for finding in findings} == {
            "recon_subdomain",
            "recon_live_host",
            "network_open_port",
            "recon_endpoint",
        }
        assert all(finding.tool_provenance["plugin_id"] in RECON_ADAPTERS for finding in findings)


def test_missing_recon_adapter_fails_its_tool_run_and_scan_continues(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One missing recon binary fails its ToolRun without running; the scan completes."""
    tenant, _ = admin
    seen: list[tuple[list[str], dict]] = []
    _fake_tools(monkeypatch, missing={"katana"}, seen=seen)

    with session_factory() as session:
        scan_id = _queue_scan(session, tenant.id, RECON_ADAPTERS, idempotency_key="recon-miss")
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"

        runs = _tool_runs(session, scan_id)
        assert set(runs) == set(RECON_ADAPTERS)
        assert runs["katana"].status == "failed"
        assert "not installed" in (runs["katana"].error or "")
        assert runs["katana"].finding_count == 0
        for pid in set(RECON_ADAPTERS) - {"katana"}:
            assert runs[pid].status == "completed"
            assert runs[pid].finding_count == 1

        categories = {finding.category for finding in _scan_findings(session, scan_id)}
        assert categories == {"recon_subdomain", "recon_live_host", "network_open_port"}

    # The missing binary was refused before any sandbox run; no katana process ran.
    ran_tools = {Path(argv[0]).name for argv, _ in seen}
    assert ran_tools == set(RECON_ADAPTERS) - {"katana"}


def test_missing_discovery_adapter_fails_its_tool_run_and_scan_continues(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One missing discovery binary fails its ToolRun without running; the scan completes."""
    tenant, _ = admin
    seen: list[tuple[list[str], dict]] = []
    _fake_tools(monkeypatch, missing={"nikto"}, seen=seen)

    with session_factory() as session:
        scan_id = _queue_scan(
            session, tenant.id, DISCOVERY_ADAPTERS, idempotency_key="discovery-miss"
        )
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"
        runs = _tool_runs(session, scan_id)
        assert set(runs) == set(DISCOVERY_ADAPTERS)
        assert runs["nikto"].status == "failed"
        assert "not installed" in (runs["nikto"].error or "")
        assert runs["nikto"].finding_count == 0
        for pid in set(DISCOVERY_ADAPTERS) - {"nikto"}:
            assert runs[pid].status == "completed"
            assert runs[pid].finding_count == 1

        categories = {finding.category for finding in _scan_findings(session, scan_id)}
        assert categories == {"web_technology", "web_discovered_path"}

    # The missing binary was refused before any sandbox run; no nikto process ran.
    ran_tools = {Path(argv[0]).name for argv, _ in seen}
    assert ran_tools == set(DISCOVERY_ADAPTERS) - {"nikto"}


def test_worker_runs_only_the_discovery_adapters_selected_by_the_plan(
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, _ = admin
    seen: list[tuple[list[str], dict]] = []
    _fake_tools(monkeypatch, seen=seen)

    with session_factory() as session:
        scan_id = _queue_scan(session, tenant.id, DISCOVERY_ADAPTERS, idempotency_key="discovery-1")
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"
        runs = _tool_runs(session, scan_id)
        assert set(runs) == set(DISCOVERY_ADAPTERS)
        assert all(run.status == "completed" for run in runs.values())

        findings = _scan_findings(session, scan_id)
        assert {finding.category for finding in findings} == {
            "nikto_finding",
            "web_technology",
            "web_discovered_path",
        }
        by_tool = {finding.tool_provenance["plugin_id"] for finding in findings}
        assert by_tool == set(DISCOVERY_ADAPTERS)

        # Multi-file tools get their tree; ffuf/gobuster get the bundled wordlist.
        by_binary = {Path(argv[0]).name: (argv, kwargs) for argv, kwargs in seen}
        assert set(by_binary) == set(DISCOVERY_ADAPTERS)
        for tool in ("nikto", "whatweb"):
            assert by_binary[tool][1].get("tool_dir") is True
        for tool in ("ffuf", "gobuster"):
            assert by_binary[tool][1].get("input_path") == DISCOVERY_WORDLIST


def test_api_queued_discovery_scan_worker_stores_findings_and_tool_runs(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Queue all four discovery adapters through HTTP, run worker, check stored results."""
    tenant, _ = admin
    seen: list[tuple[list[str], dict]] = []
    _fake_tools(monkeypatch, seen=seen)

    created = client.post(
        "/api/v1/targets", json={"kind": "web", "value": "https://app.lab.test"}
    )
    assert created.status_code == 201, created.text
    target = created.json()
    verified = client.post(
        f"/api/v1/targets/{target['id']}/verify",
        json={"observed_token": target["verification_token"]},
    )
    assert verified.status_code == 200, verified.text

    scope = client.post(
        "/api/v1/scopes",
        json={
            "target_id": target["id"],
            "hosts": ["app.lab.test"],
            "url_prefixes": ["https://app.lab.test/"],
            "ports": [443],
            "environment": "lab",
            "exclusions": [],
            "allowed_test_categories": ["web"],
            "max_requests_per_second": 2,
            "max_concurrency": 1,
            "max_duration_seconds": 300,
            "expires_at": _future().isoformat(),
        },
    )
    assert scope.status_code == 201, scope.text

    authorization = client.post(
        "/api/v1/authorizations",
        json={
            "target_id": target["id"],
            "evidence_ref": "lab://authorization",
            "expires_at": _future(30).isoformat(),
        },
    )
    assert authorization.status_code == 201, authorization.text

    plan = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target["id"],
            "scope_id": scope.json()["id"],
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": DISCOVERY_ADAPTERS,
        },
    )
    assert plan.status_code == 201, plan.text
    assert plan.json()["adapter_ids"] == DISCOVERY_ADAPTERS
    approval = client.post(
        f"/api/v1/scan-plans/{plan.json()['id']}/approve",
        json={"expires_at": _future().isoformat()},
    )
    assert approval.status_code == 201, approval.text
    started = client.post(
        "/api/v1/scans",
        json={
            "plan_id": plan.json()["id"],
            "approval_id": approval.json()["id"],
            "idempotency_key": "discovery-api-1",
        },
    )
    assert started.status_code == 201, started.text
    assert started.json()["status"] == "queued"
    scan_id = started.json()["id"]

    with session_factory() as session:
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"
        runs = _tool_runs(session, scan_id)
        assert set(runs) == set(DISCOVERY_ADAPTERS)
        for plugin_id, run in runs.items():
            assert run.status == "completed", plugin_id
            assert run.finding_count == 1, plugin_id
        findings = _scan_findings(session, scan_id)
        assert len(findings) == 4
        assert {f.tool_provenance["plugin_id"] for f in findings} == set(DISCOVERY_ADAPTERS)

    scan = client.get(f"/api/v1/scans/{scan_id}")
    assert scan.status_code == 200, scan.text
    assert scan.json()["status"] == "completed"
    rows = client.get("/api/v1/findings", params={"scan_id": scan_id})
    assert rows.status_code == 200, rows.text
    assert len(rows.json()) == 4
    assert {row["tool_provenance"]["plugin_id"] for row in rows.json()} == set(
        DISCOVERY_ADAPTERS
    )
    assert {Path(argv[0]).name for argv, _ in seen} == set(DISCOVERY_ADAPTERS)
