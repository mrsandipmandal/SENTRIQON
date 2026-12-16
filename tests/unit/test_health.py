"""Smoke test for the Phase 0 API skeleton."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sentriqon_api import __version__
from sentriqon_api.main import create_app


def test_healthz_returns_ok(tmp_path: Path) -> None:
    # Build against a fresh temp database: the app migrates it (ADR-0021).
    url = f"sqlite:///{tmp_path / 'health.db'}"
    client = TestClient(create_app(database_url=url))

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}
