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


def _reports() -> dict[str, str]:
    return {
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
        "ffuf": ('{"results":[{"url":"https://app.lab.test/admin","status":301,"length":0}]}'),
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
    reports = _reports()
    absent = missing or set()

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status",
        lambda pid: (None, None) if pid in absent else (f"/usr/bin/{pid}", _VERSIONS[pid]),
    )

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        if seen is not None:
            seen.append((list(argv), dict(kwargs)))
        out = _output_flag(argv)
        Path(out).write_text(reports[Path(argv[0]).name], encoding="utf-8")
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


def test_plan_api_accepts_and_returns_recon_adapters(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    created = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": RECON_ADAPTERS,
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["adapter_ids"] == RECON_ADAPTERS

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


def test_plan_api_accepts_and_returns_discovery_adapters(client: TestClient) -> None:
    target_id = _register_verified_target(client)
    scope_id = _create_scope(client, target_id)

    created = client.post(
        "/api/v1/scan-plans",
        json={
            "target_id": target_id,
            "scope_id": scope_id,
            "profile": "safe_active",
            "environment": "lab",
            "adapter_ids": DISCOVERY_ADAPTERS,
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["adapter_ids"] == DISCOVERY_ADAPTERS
    assert created.json()["status"] == "awaiting_approval"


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
        runs = list(session.scalars(select(ToolRun).where(ToolRun.scan_id == scan_id)))
        assert {run.plugin_id for run in runs} == set(RECON_ADAPTERS)
        assert all(run.status == "completed" for run in runs)

        findings = list(session.scalars(select(Finding).where(Finding.scan_id == scan_id)))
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
    """One missing recon binary fails only its ToolRun; the scan still completes."""
    tenant, _ = admin
    _fake_tools(monkeypatch, missing={"katana"})

    with session_factory() as session:
        scan_id = _queue_scan(session, tenant.id, RECON_ADAPTERS, idempotency_key="recon-miss")
        result = run_scan(session, tenant_id=tenant.id, scan_id=scan_id, guard=_guard())
        session.commit()

        assert result.status == "completed"

        runs = {
            run.plugin_id: run
            for run in session.scalars(select(ToolRun).where(ToolRun.scan_id == scan_id))
        }
        assert set(runs) == set(RECON_ADAPTERS)
        assert runs["katana"].status == "failed"
        assert "not installed" in (runs["katana"].error or "")
        assert runs["katana"].finding_count == 0
        for pid in ("subfinder", "httpx", "naabu"):
            assert runs[pid].status == "completed"
            assert runs[pid].finding_count == 1

        categories = {
            finding.category
            for finding in session.scalars(select(Finding).where(Finding.scan_id == scan_id))
        }
        assert categories == {"recon_subdomain", "recon_live_host", "network_open_port"}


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
        runs = {
            run.plugin_id: run
            for run in session.scalars(select(ToolRun).where(ToolRun.scan_id == scan_id))
        }
        assert set(runs) == set(DISCOVERY_ADAPTERS)
        assert all(run.status == "completed" for run in runs.values())

        findings = list(session.scalars(select(Finding).where(Finding.scan_id == scan_id)))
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
        assert by_binary["nikto"][1].get("tool_dir") is True
        assert by_binary["whatweb"][1].get("tool_dir") is True
        for tool in ("ffuf", "gobuster"):
            assert by_binary[tool][1].get("input_path") == DISCOVERY_WORDLIST
