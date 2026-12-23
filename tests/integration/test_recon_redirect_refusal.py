"""Integration test: a real recon tool run hits an out-of-scope redirect.

Two loopback HTTP servers stand in for the lab. The in-scope server answers
with a 302 whose ``Location`` points at ``other.example.test`` (a second
loopback server behind an out-of-scope host name). The real installed pinned
``httpx`` binary runs through the adapter's ``execute()`` path, the sandbox
and ``ScopedProxy``.

The production adapter does not follow redirects. This test adds httpx's
documented ``-fr`` flag to the real argv so the tool asks the proxy for the
second destination. The proxy must refuse it (403), log the refused
destination, and the second server must receive no request. The adapter must
still keep the in-scope finding and record the out-of-scope target.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sentriqon_api.scanning import egress
from sentriqon_api.scanning.adapters.httpx_scan import HttpxAdapter
from sentriqon_api.scanning.contracts import JobSpec
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import resolve_tool_binary

_OUT_OF_SCOPE_HOST = "other.example.test"


class _RedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    location: str = ""
    hits: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
        return None

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        type(self).hits.append(self.path)
        body = b"redirect"
        self.send_response(302)
        self.send_header("Location", self.location)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class _SecondHopHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
        return None

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        type(self).hits.append(self.path)
        body = b"should-not-be-reached"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def _server(host: str, handler: type[BaseHTTPRequestHandler]) -> Iterator[int]:
    server = HTTPServer((host, 0), handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _RedirectFollowingHttpxAdapter(HttpxAdapter):
    """Real httpx adapter, with the tool's redirect-follow flag enabled."""

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        argv = super().build_argv(job, guard, output_path, proxy_url=proxy_url)
        return [argv[0], "-fr", *argv[1:]]


def _require_real_httpx(monkeypatch: pytest.MonkeyPatch) -> str:
    if shutil.which("bwrap") is None or shutil.which("systemd-run") is None:
        pytest.skip("sandbox (bwrap + systemd-run) not available on this host")
    tools_dir = os.environ.get("SENTRIQON_TOOLS_DIR") or str(
        Path.home() / ".local" / "sentriqon-tools"
    )
    monkeypatch.setenv("SENTRIQON_TOOLS_DIR", tools_dir)
    monkeypatch.setenv("SENTRIQON_SANDBOX_BINARY_TOOLS", "1")
    binary = resolve_tool_binary("httpx")
    if binary is None:
        pytest.skip("pinned httpx binary is not installed")
    return binary


def test_real_httpx_run_refuses_out_of_scope_redirect_destination(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _require_real_httpx(monkeypatch)
    real_ip_is_blocked = egress.ip_is_blocked

    def allow_loopback(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool
    ) -> bool:
        if ip.is_loopback:
            return False
        return real_ip_is_blocked(ip, allow_private=allow_private)

    # Test-only seam: production still blocks loopback unconditionally.
    monkeypatch.setattr(egress, "ip_is_blocked", allow_loopback)
    _RedirectHandler.hits = []
    _SecondHopHandler.hits = []

    with (
        _server("127.0.0.1", _SecondHopHandler) as second_port,
        _server("127.0.0.1", _RedirectHandler) as first_port,
    ):
        location = f"http://{_OUT_OF_SCOPE_HOST}:{second_port}/secret"
        _RedirectHandler.location = location
        base_url = f"http://127.0.0.1:{first_port}/"
        guard = EgressGuard(
            allowed_hosts=frozenset({"127.0.0.1"}),
            url_prefixes=(base_url,),
            allowed_ports=frozenset({first_port, second_port}),
            allow_private=True,
            resolver=lambda _host: ["127.0.0.1"],
        )
        job = JobSpec(
            scan_id="redirect-refusal",
            tenant_id="lab",
            target_id="lab-fixture",
            profile="safe_active",
            environment="lab",
            hosts=("127.0.0.1",),
            url_prefixes=(base_url,),
            ports=(first_port, second_port),
            allowed_test_categories=("web",),
            max_requests_per_second=4,
            max_concurrency=1,
            max_duration_seconds=30,
            allow_private=True,
        )
        with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
            findings = _RedirectFollowingHttpxAdapter().execute(job, guard)

    assert _RedirectHandler.hits == ["/"]
    assert _SecondHopHandler.hits == []
    assert any(
        "refused destination" in record.getMessage()
        and f"{_OUT_OF_SCOPE_HOST}:{second_port}" in record.getMessage()
        for record in caplog.records
    )
    # httpx followed the redirect, saw the proxy's 403, and reported the
    # in-scope URL with that status. No out-of-scope host becomes a finding.
    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "recon_live_host"
    assert finding.affected_location == base_url
    assert finding.raw["status"] == 403
    assert all(_OUT_OF_SCOPE_HOST not in item.affected_location for item in findings)
