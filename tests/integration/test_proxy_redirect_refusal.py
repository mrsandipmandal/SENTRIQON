"""Integration test: a local fixture redirects to an out-of-scope host.

The first hop is in scope and is reached through ``ScopedProxy``. The fixture
answers with a 302 whose ``Location`` points at another loopback server on an
out-of-scope host name. A client that follows the redirect through the same
proxy must get a 403 refusal, and the second fixture must never receive a
connection.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sentriqon_api.scanning import egress
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy

_OUT_OF_SCOPE_HOST = "other.example.test"


class _RedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    location: str = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
        return None

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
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


def _request_via_proxy(proxy_port: int, url: str) -> bytes:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    try:
        sock.sendall(
            f"GET {url} HTTP/1.1\r\nHost: {url.split('/')[2]}\r\nConnection: close\r\n\r\n".encode()
        )
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data
    finally:
        sock.close()


def _location_header(response: bytes) -> str:
    head = response.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"location":
            return value.strip().decode("latin-1")
    return ""


def test_proxy_refuses_redirect_to_out_of_scope_host(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real_ip_is_blocked = egress.ip_is_blocked

    def allow_loopback(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool
    ) -> bool:
        if ip.is_loopback:
            return False
        return real_ip_is_blocked(ip, allow_private=allow_private)

    # Test-only seam: production still blocks loopback unconditionally.
    monkeypatch.setattr(egress, "ip_is_blocked", allow_loopback)
    _SecondHopHandler.hits = []

    with (
        _server("127.0.0.1", _SecondHopHandler) as second_port,
        _server("127.0.0.1", _RedirectHandler) as first_port,
    ):
        _RedirectHandler.location = f"http://{_OUT_OF_SCOPE_HOST}:{second_port}/secret"
        guard = EgressGuard(
            allowed_hosts=frozenset({"127.0.0.1"}),
            url_prefixes=(),
            allowed_ports=frozenset({first_port}),
            allow_private=True,
            resolver=lambda _host: ["127.0.0.1"],
        )
        with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
            with ScopedProxy(guard) as proxy:
                first_url = f"http://127.0.0.1:{first_port}/"
                first = _request_via_proxy(proxy.port, first_url)
                assert b" 302 " in first.split(b"\r\n", 1)[0], first

                # Follow the redirect from the report, as a client would.
                location = _location_header(first)
                assert location == (f"http://{_OUT_OF_SCOPE_HOST}:{second_port}/secret")
                second = _request_via_proxy(proxy.port, location)
                assert second.startswith(b"HTTP/1.0 403"), second

    assert _SecondHopHandler.hits == []
    assert any(
        "refused destination" in record.getMessage()
        and f"{_OUT_OF_SCOPE_HOST}:{second_port}" in record.getMessage()
        for record in caplog.records
    )
