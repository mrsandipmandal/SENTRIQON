"""Systemd deployment files (ADR-0027 owner decision)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNITS = ROOT / "deploy" / "systemd"


def _read(name: str) -> str:
    return (UNITS / name).read_text(encoding="utf-8")


def test_api_unit_is_hardened_and_loopback_only() -> None:
    text = _read("sentriqon-api.service")
    assert "User=sentriqon" in text
    assert "Group=sentriqon" in text
    assert "User=root" not in text
    assert "EnvironmentFile=/etc/sentriqon/sentriqon.env" in text
    assert "uvicorn --app-dir apps/api sentriqon_api.main:app" in text
    assert "--host 127.0.0.1" in text
    assert "NoNewPrivileges=true" in text
    assert "ProtectSystem=strict" in text
    assert "ReadWritePaths=/var/lib/sentriqon" in text
    # The API process must not run the worker.
    assert "run_worker" not in text


def test_migrate_unit_uses_alembic_owner_url() -> None:
    text = _read("sentriqon-migrate.service")
    assert "Type=oneshot" in text
    assert "EnvironmentFile=/etc/sentriqon/sentriqon-migrate.env" in text
    assert "alembic -c migrations/alembic.ini upgrade head" in text


def test_retention_and_billing_units_have_daily_and_monthly_timers() -> None:
    assert "scripts/run_retention.py" in _read("sentriqon-retention.service")
    assert "OnCalendar=daily" in _read("sentriqon-retention.timer")
    assert "scripts/run_billing.py" in _read("sentriqon-billing.service")
    assert "OnCalendar=*-*-01 02:00:00" in _read("sentriqon-billing.timer")


def test_scheduled_scan_units_queue_without_running_worker() -> None:
    service = _read("sentriqon-scan.service")
    assert "Type=oneshot" in service
    assert "User=sentriqon" in service
    assert "scripts/run_scheduled_scans.py" in service
    assert "run_worker" not in service
    assert "EnvironmentFile=/etc/sentriqon/sentriqon.env" in service
    timer = _read("sentriqon-scan.timer")
    assert "OnCalendar=hourly" in timer
    assert "Persistent=true" in timer
    assert "Unit=sentriqon-scan.service" in timer
    assert "WantedBy=timers.target" in timer


def test_worker_user_unit_runs_worker_script_only() -> None:
    text = _read("user/sentriqon-worker.service")
    assert "scripts/run_worker.py --once" in text
    assert "User=root" not in text
    timer = _read("user/sentriqon-worker.timer")
    assert "OnUnitActiveSec=30s" in timer
    assert "Unit=sentriqon-worker.service" in timer
