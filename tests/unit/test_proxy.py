"""Scoped egress proxy: guard allows/denies, CONNECT tunnel relay."""

from __future__ import annotations

import socket
import threading

import pytest

from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy


def _guard(
    hosts: tuple[str, ...], ports: tuple[int, ...], lab_ip: str = "127.0.0.1"
) -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset(hosts),
        url_prefixes=(),
        allowed_ports=frozenset(ports),
        resolver=lambda _h: [lab_ip],
        allow_private=True,
    )


def _connect(proxy_host: str, proxy_port: int, authority: str) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=10)
    sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return sock, data


def _lab_ip() -> str:
    """A non-loopback local address for the echo target.

    The guard always blocks loopback; a lab scope opts in with
    ``allow_private`` and a LAN address, which is the supported shape.
    """
    return socket.gethostbyname(socket.gethostname())


def test_proxy_allows_in_scope_connect_and_relays() -> None:
    lab_ip = _lab_ip()
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((lab_ip, 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        data = conn.recv(4096)
        conn.sendall(b"echo:" + data)
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    guard = _guard((lab_ip,), (port,), lab_ip=lab_ip)
    with ScopedProxy(guard) as proxy:
        sock, head = _connect("127.0.0.1", proxy.port, f"{lab_ip}:{port}")
        assert head.startswith(b"HTTP/1.0 200")
        sock.sendall(b"ping")
        assert sock.recv(4096) == b"echo:ping"
        sock.close()
    thread.join(timeout=5)
    server.close()


def test_proxy_refuses_out_of_scope_host() -> None:
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        sock, head = _connect("127.0.0.1", proxy.port, "other.example.test:443")
        assert b"403" in head.split(b"\r\n")[0]
        sock.close()


def test_proxy_refuses_out_of_scope_port() -> None:
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        sock, head = _connect("127.0.0.1", proxy.port, "127.0.0.1:22")
        assert b"403" in head.split(b"\r\n")[0]
        sock.close()


def test_proxy_plain_get_out_of_scope_refused() -> None:
    # Plain absolute-form GET goes through the same guard: an
    # out-of-scope host is refused (403), never forwarded.
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(b"GET http://other.example.test/ HTTP/1.1\r\nHost: other.example.test\r\n\r\n")
        data = sock.recv(4096)
        assert b"403" in data.split(b"\r\n")[0]
        sock.close()


def test_proxy_plain_get_origin_form_refused() -> None:
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        data = sock.recv(4096)
        assert b"400" in data.split(b"\r\n")[0]
        sock.close()


def test_proxy_url_is_loopback_only() -> None:
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        assert proxy.url.startswith("http://127.0.0.1:")
        assert proxy.port > 0
        assert proxy.socks_url.startswith("127.0.0.1:")
        assert proxy.socks_port > 0


def _socks_connect(proxy_port: int, host: str, port: int) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    sock.sendall(b"\x05\x01\x00")
    greeting = sock.recv(2)
    assert greeting == b"\x05\x00"
    raw_host = host.encode("idna")
    req = b"\x05\x01\x00\x03" + bytes([len(raw_host)]) + raw_host + port.to_bytes(2, "big")
    sock.sendall(req)
    return sock, sock.recv(10)


def test_socks_proxy_allows_in_scope_and_relays() -> None:
    lab_ip = _lab_ip()
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((lab_ip, 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve() -> None:
        conn, _ = server.accept()
        data = conn.recv(4096)
        conn.sendall(b"echo:" + data)
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    guard = _guard((lab_ip,), (port,), lab_ip=lab_ip)
    with ScopedProxy(guard) as proxy:
        sock, reply = _socks_connect(proxy.socks_port, lab_ip, port)
        assert reply[:2] == b"\x05\x00"
        sock.sendall(b"ping")
        assert sock.recv(4096) == b"echo:ping"
        sock.close()
    thread.join(timeout=5)
    server.close()


def test_socks_proxy_refuses_out_of_scope_host() -> None:
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard) as proxy:
        sock, reply = _socks_connect(proxy.socks_port, "other.example.test", 443)
        assert reply[:2] == b"\x05\x02"
        sock.close()


def test_proxy_audit_logs_refused_destination(caplog: pytest.LogCaptureFixture) -> None:
    import logging

    guard = _guard(("127.0.0.1",), (443,))
    with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
        with ScopedProxy(guard) as proxy:
            sock, head = _connect("127.0.0.1", proxy.port, "other.example.test:443")
            assert b"403" in head.split(b"\r\n")[0]
            sock.close()
    assert any(
        "refused destination" in record.getMessage()
        and "other.example.test:443" in record.getMessage()
        for record in caplog.records
    )


def test_proxy_audit_sink_receives_refused_destination() -> None:
    events: list[dict[str, str]] = []
    guard = _guard(("127.0.0.1",), (443,))
    with ScopedProxy(guard, audit_log=events) as proxy:
        sock, head = _connect("127.0.0.1", proxy.port, "other.example.test:443")
        assert b"403" in head.split(b"\r\n")[0]
        sock.close()
    assert events
    assert events[0]["event"] == "destination_refused"
    assert events[0]["destination"] == "other.example.test:443"
    assert events[0]["reason"] == "host_not_in_scope"


def test_socks_proxy_audit_logs_refused_destination(caplog: pytest.LogCaptureFixture) -> None:
    import logging

    guard = _guard(("127.0.0.1",), (443,))
    with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
        with ScopedProxy(guard) as proxy:
            sock, reply = _socks_connect(proxy.socks_port, "other.example.test", 443)
            assert reply[:2] == b"\x05\x02"
            sock.close()
    assert any(
        "refused destination" in record.getMessage()
        and "other.example.test:443" in record.getMessage()
        for record in caplog.records
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
