"""Smoke test for the Phase 0 API skeleton."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentriqon_api import __version__
from sentriqon_api.main import create_app


def test_healthz_returns_ok() -> None:
    client = TestClient(create_app())

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}
