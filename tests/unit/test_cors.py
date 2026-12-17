"""CORS: only localhost origins receive allow-origin headers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from sentriqon_api.main import create_app


def test_cors_allows_localhost_origin(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'cors.db'}"
    client = TestClient(create_app(database_url=url))

    response = client.get("/healthz", headers={"Origin": "http://localhost:8001"})

    assert response.headers.get("access-control-allow-origin") == "http://localhost:8001"


def test_cors_rejects_foreign_origin(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'cors.db'}"
    client = TestClient(create_app(database_url=url))

    response = client.get("/healthz", headers={"Origin": "http://evil.example.com"})

    assert "access-control-allow-origin" not in response.headers


def test_cors_uses_configured_origin_list(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("SENTRIQON_CORS_ALLOWED_ORIGINS", "https://app.example.com")
    url = f"sqlite:///{tmp_path / 'cors.db'}"
    client = TestClient(create_app(database_url=url))

    allowed = client.get("/healthz", headers={"Origin": "https://app.example.com"})
    assert allowed.headers.get("access-control-allow-origin") == "https://app.example.com"

    blocked = client.get("/healthz", headers={"Origin": "http://localhost:8001"})
    assert "access-control-allow-origin" not in blocked.headers
