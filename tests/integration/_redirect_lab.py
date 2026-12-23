"""Shared lab fixture for the redirect refusal integration tests."""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sentriqon_api.scanning import egress

OUT_OF_SCOPE_HOST = "other.example.test"


class RedirectHandler(BaseHTTPRequestHandler):
    """Answer every GET with a 302 to ``location`` and record each hit."""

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


class SecondHopHandler(BaseHTTPRequestHandler):
    """Record each hit; it must stay empty when the proxy refuses the target."""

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
def lab_server(handler: type[BaseHTTPRequestHandler]) -> Iterator[int]:
    """Serve one handler on a free loopback port."""
    server = HTTPServer(("127.0.0.1", 0), handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def allow_loopback_egress(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the test-only egress seam; production still blocks loopback."""
    real_ip_is_blocked = egress.ip_is_blocked

    def allow_loopback(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool
    ) -> bool:
        if ip.is_loopback:
            return False
        return real_ip_is_blocked(ip, allow_private=allow_private)

    monkeypatch.setattr(egress, "ip_is_blocked", allow_loopback)


def assert_proxy_refused(caplog: pytest.LogCaptureFixture, host: str, port: int) -> None:
    """Assert the proxy log records a refusal for ``host:port``."""
    assert any(
        "refused destination" in record.getMessage() and f"{host}:{port}" in record.getMessage()
        for record in caplog.records
    )
