"""Live smoke test: a real TLS target reached through the scoped HTTP CONNECT proxy.

The unit tests in ``tests/unit/test_proxy.py`` relay plaintext bytes over CONNECT.
This test starts a real HTTPS server with a self-signed certificate on loopback
and performs a TLS handshake with certificate verification through
``ScopedProxy``'s HTTP listener. It uses the same test-only guard seam as the
WebSocket tests so it runs on hosts with no LAN address.
"""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from sentriqon_api.scanning import egress
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy

_TLS_BODY = b"sentriqon-tls-ok"


def _write_self_signed_cert(directory: Path, lab_ip: str) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, lab_ip)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(lab_ip))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "lab-cert.pem"
    key_path = directory / "lab-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _LabTLSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
        return None

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(_TLS_BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(_TLS_BODY)


@contextmanager
def _https_fixture(lab_ip: str, cert_path: Path, key_path: Path) -> Iterator[int]:
    server = HTTPServer((lab_ip, 0), _LabTLSHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _connect_tunnel(proxy_port: int, authority: str) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            break
        head += chunk
    assert head.startswith(b"HTTP/1.0 200"), head
    return sock


def test_tls_target_reached_through_scoped_http_connect_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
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
    host = "127.0.0.1"
    cert_path, key_path = _write_self_signed_cert(tmp_path, host)

    with _https_fixture(host, cert_path, key_path) as port:
        guard = EgressGuard(
            allowed_hosts=frozenset({host}),
            url_prefixes=(),
            allowed_ports=frozenset({port}),
            allow_private=True,
            resolver=lambda _host: [host],
        )
        with ScopedProxy(guard) as proxy:
            sock = _connect_tunnel(proxy.port, f"{host}:{port}")
            client_context = ssl.create_default_context(cafile=str(cert_path))
            with client_context.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(
                    f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode()
                )
                response = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    response += chunk

    assert response.startswith(b"HTTP/1.1 200 OK"), response
    assert response.endswith(_TLS_BODY), response
