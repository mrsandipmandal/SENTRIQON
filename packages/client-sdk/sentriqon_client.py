"""Minimal Sentriqon API client (stdlib only).

Wraps the REST surface the dashboard and scripts use. No secret is
stored on disk by this module; the caller passes the key.

Example::

    from sentriqon_client import SentriqonClient
    client = SentriqonClient("http://127.0.0.1:8000", api_key)
    print(client.health())
    print(client.quota())
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any


class SentriqonClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        self._base = base_url.rstrip("/")
        self._key = api_key

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(  # noqa: S310 - caller-set base URL
            self._base + path,
            data=data,
            method=method,
            headers={"X-API-Key": self._key, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - caller-set base
            return json.loads(response.read().decode("utf-8"))

    def health(self) -> Any:
        return self._request("GET", "/healthz")

    def quota(self) -> Any:
        return self._request("GET", "/api/v1/tenant/quota")

    def rate_limit(self) -> Any:
        return self._request("GET", "/api/v1/tenant/rate-limit")

    def list_findings(self, severity: str | None = None, scan_id: str | None = None) -> Any:
        query = []
        if severity:
            query.append(f"severity={severity}")
        if scan_id:
            query.append(f"scan_id={scan_id}")
        suffix = ("?" + "&".join(query)) if query else ""
        return self._request("GET", f"/api/v1/findings{suffix}")

    def start_scan(self, plan_id: str, approval_id: str, idempotency_key: str) -> Any:
        return self._request(
            "POST",
            "/api/v1/scans",
            {"plan_id": plan_id, "approval_id": approval_id, "idempotency_key": idempotency_key},
        )

    def generate_report(self, scan_id: str, fmt: str = "json") -> Any:
        return self._request("POST", "/api/v1/reports", {"scan_id": scan_id, "format": fmt})

    def list_plugins(self) -> Any:
        return self._request("GET", "/api/v1/plugins")

    def list_invoices(self) -> Any:
        return self._request("GET", "/api/v1/tenant/billing/invoices")

    def generate_invoice(self, period: str | None = None) -> Any:
        body: dict[str, Any] = {"period": period} if period else {}
        return self._request("POST", "/api/v1/tenant/billing/invoices", body)
