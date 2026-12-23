"""Integration test: a local fixture redirects to an out-of-scope host.

The first hop is in scope and is reached through ``ScopedProxy``. The fixture
answers with a 302 whose ``Location`` points at another loopback server on an
out-of-scope host name. A client that follows the redirect through the same
proxy must get a 403 refusal, and the second fixture must never receive a
connection.
"""

from __future__ import annotations

import logging
import socket
from urllib.parse import urlsplit

import pytest

from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy
from tests.integration._redirect_lab import (
    OUT_OF_SCOPE_HOST,
    RedirectHandler,
    SecondHopHandler,
    allow_loopback_egress,
    assert_proxy_refused,
    lab_server,
)


def _request_via_proxy(proxy_port: int, url: str) -> bytes:
    host = urlsplit(url).netloc
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    try:
        sock.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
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
    allow_loopback_egress(monkeypatch)
    SecondHopHandler.hits = []

    with (
        lab_server(SecondHopHandler) as second_port,
        lab_server(RedirectHandler) as first_port,
    ):
        RedirectHandler.location = f"http://{OUT_OF_SCOPE_HOST}:{second_port}/secret"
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
                assert location == f"http://{OUT_OF_SCOPE_HOST}:{second_port}/secret"
                second = _request_via_proxy(proxy.port, location)
                assert second.startswith(b"HTTP/1.0 403"), second

    assert SecondHopHandler.hits == []
    assert_proxy_refused(caplog, OUT_OF_SCOPE_HOST, second_port)
