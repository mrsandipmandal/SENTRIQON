"""Assignment flow: saved and audited with webhook off, and safe on webhook failure."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.error import URLError

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentriqon_api.db.base import utcnow
from sentriqon_api.db.models import AuditEvent, Finding, Tenant
from sentriqon_api.services import notifications
from tests.conftest import auth_headers


def _seed_finding(session: Session, tenant_id: str) -> str:
    finding = Finding(
        tenant_id=tenant_id,
        scan_id="scn_assign",
        target_id="tgt_assign",
        fingerprint="assign-fp",
        title="XSS in lab app",
        category="cross_site_scripting",
        severity="high",
        confidence="high",
        affected_location="https://lab.test/search",
        description="Reflected input in search.",
        cwe_ids=["CWE-79"],
        standard_refs=[],
        tool_provenance={},
        first_seen=utcnow(),
        last_seen=utcnow(),
    )
    session.add(finding)
    session.commit()
    return finding.id


def _audit_actions(session_factory: sessionmaker[Session], tenant_id: str) -> list[str]:
    with session_factory() as session:
        return list(
            session.scalars(select(AuditEvent.action).where(AuditEvent.tenant_id == tenant_id))
        )


def test_assignment_is_saved_and_audited_when_webhook_is_disabled(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    make_key: Callable[[str, str], tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, _ = admin
    assignee_id, _ = make_key(tenant.id, "security_analyst")
    _, auditor_key = make_key(tenant.id, "auditor")
    monkeypatch.delenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", raising=False)

    def no_call(*_args: Any, **_kwargs: Any) -> bool:
        raise AssertionError("webhook must not be called when disabled")

    monkeypatch.setattr(notifications, "_post_json", no_call)

    with session_factory() as session:
        finding_id = _seed_finding(session, tenant.id)

    due = datetime(2026, 12, 20, tzinfo=UTC)
    response = client.post(
        f"/api/v1/findings/{finding_id}/assign",
        json={"assignee_id": assignee_id, "due_at": due.isoformat()},
    )
    assert response.status_code == 200, response.text
    assert response.json()["assignee_id"] == assignee_id

    with session_factory() as session:
        finding = session.get(Finding, finding_id)
        assert finding is not None
        assert finding.assignee_id == assignee_id
        assert finding.due_at is not None

    assert "finding.assign" in _audit_actions(session_factory, tenant.id)
    assert not any(
        action.startswith("notification.") for action in _audit_actions(session_factory, tenant.id)
    )

    audit = TestClient(client.app).get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert audit.status_code == 200, audit.text
    assert "finding.assign" in {event["action"] for event in audit.json()}


def test_failed_webhook_does_not_break_assignment(
    client: TestClient,
    session_factory: sessionmaker[Session],
    admin: tuple[Tenant, str],
    make_key: Callable[[str, str], tuple[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant, _ = admin
    assignee_id, _ = make_key(tenant.id, "security_analyst")
    _, auditor_key = make_key(tenant.id, "auditor")
    monkeypatch.setenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", "https://hooks.example.test/x")

    def broken_urlopen(*_args: Any, **_kwargs: Any) -> Any:
        raise URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", broken_urlopen)

    with session_factory() as session:
        finding_id = _seed_finding(session, tenant.id)

    response = client.post(
        f"/api/v1/findings/{finding_id}/assign",
        json={"assignee_id": assignee_id},
    )
    assert response.status_code == 200, response.text
    assert response.json()["assignee_id"] == assignee_id

    with session_factory() as session:
        finding = session.get(Finding, finding_id)
        assert finding is not None
        assert finding.assignee_id == assignee_id

    actions = _audit_actions(session_factory, tenant.id)
    assert "finding.assign" in actions
    assert "notification.failed" in actions
    assert "notification.sent" not in actions

    audit = TestClient(client.app).get("/api/v1/audit-events", headers=auth_headers(auditor_key))
    assert audit.status_code == 200, audit.text
    events = {event["action"]: event for event in audit.json()}
    assert "finding.assign" in events
    failed = events["notification.failed"]
    assert failed["object_id"] == finding_id
    assert failed["detail"] == {"event": "finding.assigned"}
