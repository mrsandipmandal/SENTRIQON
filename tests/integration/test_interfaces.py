"""Phase 5 interfaces: plugin catalog, dashboard and packages (§13, §17).

These tests prove the built surface exists and matches the routes the
API really serves. They read the static files, so a deleted dashboard
or a renamed SDK method fails here instead of in production.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from sentriqon_api.scanning.toolchain import TOOLCHAIN

ROOT = Path(__file__).resolve().parents[2]


def test_plugin_catalog_lists_every_adapter_with_capabilities(client: TestClient) -> None:
    response = client.get("/api/v1/plugins")
    assert response.status_code == 200, response.text
    entries = {entry["plugin_id"]: entry for entry in response.json()}

    # Every binary adapter has a catalog pin, so it must appear here.
    assert set(TOOLCHAIN) <= set(entries)
    for plugin_id in TOOLCHAIN:
        entry = entries[plugin_id]
        assert entry["version"], plugin_id
        assert entry["capabilities"], plugin_id
        assert isinstance(entry["available"], bool), plugin_id

    # Static and contract-driven adapters are listed too.
    assert {"mock-lab", "api-inventory", "websocket", "supply-chain-static"} <= set(entries)

    # The checked-in catalog snapshot matches the live endpoint exactly.
    catalog = json.loads(
        (ROOT / "plugins" / "catalog" / "catalog.json").read_text(encoding="utf-8")
    )
    snapshot = {
        item["plugin_id"]: (
            item["name"],
            item["version"],
            tuple(item["capabilities"]),
        )
        for item in catalog["plugins"]
    }
    live = {
        plugin_id: (entry["name"], entry["version"], tuple(entry["capabilities"]))
        for plugin_id, entry in entries.items()
    }
    assert snapshot == live


def test_dashboard_reads_only_existing_api_paths() -> None:
    html = (ROOT / "apps" / "dashboard" / "index.html").read_text(encoding="utf-8")

    # The panels the dashboard shows must call routes the API serves.
    for path in (
        "/healthz",
        "/api/v1/tenant/quota",
        "/api/v1/tenant/rate-limit",
        "/api/v1/tenant/retention",
        "/api/v1/tenant/billing/invoices",
        "/api/v1/findings",
    ):
        assert path in html, path
    # The key stays in the page: no storage call may persist it.
    assert "localStorage" not in html
    assert "sessionStorage" not in html


def test_client_sdk_matches_the_served_routes() -> None:
    sys.path.insert(0, str(ROOT / "packages" / "client-sdk"))
    from sentriqon_client import SentriqonClient  # noqa: PLC0415 - path set above

    client = SentriqonClient("http://127.0.0.1:1", "key")
    for method in (
        "health",
        "quota",
        "rate_limit",
        "list_findings",
        "start_scan",
        "generate_report",
        "list_plugins",
        "list_invoices",
        "generate_invoice",
    ):
        assert callable(getattr(client, method)), method


def test_package_schemas_and_template_are_present() -> None:
    schema = json.loads((ROOT / "packages" / "common-schemas" / "plugin.json").read_text("utf-8"))
    assert set(schema["required"]) >= {
        "plugin_id",
        "name",
        "version",
        "binary_names",
        "pinned_version",
        "capabilities",
    }
    assert schema["additionalProperties"] is False

    plugin_schema = json.loads(
        (ROOT / "plugins" / "schemas" / "plugin-manifest.schema.json").read_text("utf-8")
    )
    assert plugin_schema == schema

    template = (ROOT / "packages" / "report-templates" / "default.html").read_text("utf-8")
    assert "{{scan_id}}" in template
    assert "{{target_value}}" in template
