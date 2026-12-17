"""Remaining slice tests: monitoring endpoints, signing tool, webhook, availability runner."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sentriqon_api.scanning.adapters.availability import AvailabilityAdapter
from sentriqon_api.scanning.availability_runner import (
    TransportResult,
    run_bounded,
)
from sentriqon_api.scanning.contracts import JobSpec
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.network import LoadBudget, StopThresholds
from sentriqon_api.scanning.plugin_signing import (
    canonical_manifest_bytes,
    generate_key_pair,
    sign_manifest,
    trusted_public_key_pem_from_env,
    verify_manifest_signature,
)
from sentriqon_api.services import notifications


def _budget(**overrides: int) -> LoadBudget:
    base = dict(
        max_requests_per_second=10,
        max_concurrency=2,
        max_duration_seconds=10,
        max_total_requests=100,
        max_data_transfer_bytes=10_000_000,
    )
    base.update(overrides)
    return LoadBudget(**base)


def _job(**overrides: Any) -> JobSpec:
    base: dict[str, Any] = dict(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="availability_controlled",
        environment="staging",
        hosts=("app.example.test",),
        url_prefixes=("https://app.example.test/",),
        ports=(443,),
        allowed_test_categories=(),
        max_requests_per_second=1,
        max_concurrency=1,
        max_duration_seconds=3,
    )
    base.update(overrides)
    return JobSpec(**base)


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.example.test"}),
        url_prefixes=("https://app.example.test/",),
        allowed_ports=frozenset({443}),
        resolver=lambda _h: ["93.184.216.34"],
    )


# --- monitoring endpoints -------------------------------------------------- #


def test_readyz_and_metrics_report_ready(client: TestClient) -> None:
    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready"}

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    body = response.text
    assert "sentriqon_up 1" in body
    assert "sentriqon_ready 1" in body
    assert "sentriqon_info{" in body
    assert 'sentriqon_http_requests_total{method="GET",status="200"}' in body
    # No tenant or finding identifiers are exposed.
    assert "Acme" not in body
    assert "acme" not in body


def test_readyz_reports_503_when_database_fails() -> None:
    class _BrokenFactory:
        def __call__(self) -> Any:
            raise RuntimeError("database down")

    from sentriqon_api.main import create_app

    client = TestClient(create_app(session_factory=_BrokenFactory()))  # type: ignore[arg-type]
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    metrics = client.get("/metrics")
    assert "sentriqon_ready 0" in metrics.text


# --- assignment webhook ---------------------------------------------------- #


def test_assignment_notification_is_disabled_without_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", raising=False)

    def fail(*_args: Any, **_kwargs: Any) -> bool:
        raise AssertionError("webhook must not be called when disabled")

    monkeypatch.setattr(notifications, "_post_json", fail)
    outcome = notifications.notify_finding_assigned(
        tenant_id="ten_1",
        finding_id="fnd_1",
        assignee_id="usr_1",
        due_at=None,
        actor="usr_2",
    )
    assert outcome == "disabled"


def test_assignment_notification_posts_id_only_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, dict[str, object]]] = []

    def fake_post(url: str, payload: dict[str, object]) -> bool:
        sent.append((url, payload))
        return True

    monkeypatch.setenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", "https://hooks.example.test/x")
    monkeypatch.setattr(notifications, "_post_json", fake_post)
    due = datetime(2026, 12, 20, tzinfo=UTC)
    outcome = notifications.notify_finding_assigned(
        tenant_id="ten_1",
        finding_id="fnd_1",
        assignee_id="usr_1",
        due_at=due,
        actor="usr_2",
    )
    assert outcome == "sent"
    url, payload = sent[0]
    assert url == "https://hooks.example.test/x"
    assert payload == {
        "event": "finding.assigned",
        "tenant_id": "ten_1",
        "finding_id": "fnd_1",
        "assignee_id": "usr_1",
        "due_at": due.isoformat(),
        "actor": "usr_2",
    }


def test_assignment_notification_failure_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTRIQON_NOTIFICATION_WEBHOOK_URL", "https://hooks.example.test/x")
    monkeypatch.setattr(notifications, "_post_json", lambda _url, _payload: False)
    outcome = notifications.notify_finding_assigned(
        tenant_id="ten_1",
        finding_id="fnd_1",
        assignee_id="usr_1",
        due_at=None,
        actor="usr_2",
    )
    assert outcome == "failed"


# --- plugin signing tool --------------------------------------------------- #


def test_plugin_signing_keygen_sign_and_verify(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    private_pem, public_pem = generate_key_pair()
    manifest = {"plugin_id": "demo", "name": "Demo", "version": "1"}
    signed = sign_manifest(manifest, private_key_pem=private_pem)
    assert "signature" in signed
    assert signed["signature"] != manifest.get("signature")
    assert verify_manifest_signature(signed, trusted_public_key_pem=public_pem).status == "valid"
    tampered = dict(signed)
    tampered["name"] = "Other"
    assert (
        verify_manifest_signature(tampered, trusted_public_key_pem=public_pem).status == "invalid"
    )
    assert signed["signature"] and canonical_manifest_bytes(signed) == canonical_manifest_bytes(
        manifest
    )


def test_trusted_public_key_is_read_from_configured_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = tmp_path / "plugin.pub.pem"
    key_file.write_bytes(b"-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n")
    monkeypatch.setenv("SENTRIQON_PLUGIN_PUBLIC_KEY", str(key_file))
    assert trusted_public_key_pem_from_env() == key_file.read_bytes()
    monkeypatch.delenv("SENTRIQON_PLUGIN_PUBLIC_KEY", raising=False)
    assert trusted_public_key_pem_from_env() is None


# --- bounded availability runner ------------------------------------------ #


def test_runner_stops_when_health_check_fails() -> None:
    calls = 0

    def health() -> bool:
        nonlocal calls
        calls += 1
        return calls == 1

    outcome = run_bounded(
        _budget(
            max_requests_per_second=1,
            max_concurrency=1,
            max_duration_seconds=3,
            max_total_requests=3,
            max_data_transfer_bytes=3 * 8192,
        ),
        lambda _url: TransportResult(200, 100, 5.0),
        target_url="https://app.example.test/",
        clock=lambda: 0.0,
        health_check=health,
    )
    assert outcome.stop_reason == "health_check_failed"
    assert outcome.stages_completed == 1
    assert outcome.requests_sent == 1


def test_runner_stops_on_error_rate() -> None:
    thresholds = StopThresholds(min_samples_for_rate_stop=2, max_error_rate=0.5)
    outcome = run_bounded(
        _budget(max_requests_per_second=10, max_total_requests=500),
        lambda _url: TransportResult(400, 10, 5.0),
        target_url="https://app.example.test/",
        clock=lambda: 0.0,
        thresholds=thresholds,
    )
    assert outcome.stop_reason == "error_rate_exceeded"
    assert outcome.requests_sent == 2
    assert outcome.error_count == 2


def test_runner_stops_on_duration_budget() -> None:
    now = 0.0

    def clock() -> float:
        nonlocal now
        now += 1.0
        return now

    budget = _budget(max_requests_per_second=5, max_duration_seconds=3, max_total_requests=100)
    outcome = run_bounded(
        budget,
        lambda _url: TransportResult(200, 50, 1.0),
        target_url="https://app.example.test/",
        clock=clock,
    )
    assert outcome.stop_reason == "duration_budget_exceeded"
    assert outcome.requests_sent < budget.max_total_requests


def test_availability_adapter_runs_plan_through_injected_transport() -> None:
    seen: list[str] = []

    def transport(url: str) -> TransportResult:
        seen.append(url)
        return TransportResult(200, 64, 2.0)

    adapter = AvailabilityAdapter(transport=transport, clock=lambda: 0.0)
    findings = adapter.execute(_job(), _guard())
    assert len(findings) == 1
    assert findings[0].category == "availability_run_completed"
    assert seen and set(seen) == {"https://app.example.test/"}
    assert findings[0].raw["requests_sent"] == len(seen) <= 3


def test_availability_adapter_still_checks_scope_for_transport() -> None:
    from sentriqon_api.scanning.egress import EgressDenied

    adapter = AvailabilityAdapter(transport=lambda _url: TransportResult(200), clock=lambda: 0.0)
    job = _job(
        hosts=("other.example.test",),
        url_prefixes=("https://other.example.test/",),
    )
    with pytest.raises(EgressDenied):
        adapter.execute(job, _guard())
