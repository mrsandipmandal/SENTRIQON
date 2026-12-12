"""Scoped egress proxy for network tools (spec §8.3, §9.4, ADR-0020).

A host-side HTTP proxy that only forwards CONNECT tunnels to
destinations the ``EgressGuard`` allows. Network tools run inside the
bubblewrap sandbox with ``--share-net`` (they share the host network
namespace, so they can reach this proxy on localhost) and are pointed
at it through fixed argv/env. The tool itself never gets a direct
socket to the target: every byte goes through this proxy, which
re-checks the destination through the guard before connecting.
Out-of-scope destinations are refused with ``403``.

Why a proxy and not a namespace filter: user namespaces with private
network namespaces do not work on this host (``Operation not
permitted``), and per-destination iptables/nft rules need root. The
proxy is the enforcement point that does not need root: it runs in
the worker process, checks ``guard.check_url`` for every CONNECT,
and resolves DNS itself so a rebind cannot swap the address after
the check.

Limits (lab slice, ADR-0020):

- HTTP CONNECT for TLS and absolute-form plain HTTP (GET/POST/PUT/
  DELETE/HEAD with a full URL) for cleartext. Nuclei sends
  absolute-form requests for http:// targets and CONNECT only for
  https://, so plain proxying is needed; it goes through the same
  guard check, resolver pinning, and connect path as CONNECT.
  Origin-form requests (no host in the request line) are refused.
- No authentication. The proxy listens on loopback only and lives
  for one scan. The sandbox shares the host network namespace, so a
  tool could in theory talk to other localhost services; the guard
  here still blocks every non-scope destination through the proxy,
  and the sandbox filesystem isolation limits the rest.
- One destination check per CONNECT or per plain request. Redirects
  inside the tunnel are the tool's own business; the guard already
  approved the host.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from sentriqon_api.scanning.egress import EgressDenied, EgressGuard

#: Socket timeout for one proxied tunnel, seconds.
_TUNNEL_TIMEOUT_SECONDS = 120.0


class ScopedProxy:
    """One-shot loopback HTTP CONNECT proxy scoped by an EgressGuard."""

    def __init__(self, guard: EgressGuard) -> None:
        self._guard = guard
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> ScopedProxy:
        guard = self._guard

        class _Handler(BaseHTTPRequestHandler):
            # HTTP/1.0 keeps the tunnel simple: one request, then raw bytes.
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
                return None

            def _connect_target(self, host: str, port: int) -> socket.socket | None:
                """Guard-check one destination and connect to a pinned address."""
                scheme = "https" if port == 443 else "http"
                url = f"{scheme}://{host}:{port}/"
                try:
                    guard.check_url(url)
                except EgressDenied:
                    return None
                try:
                    literal = ipaddress.ip_address(host)
                    addresses = [str(literal)]
                except ValueError:
                    addresses = guard.resolver(host)
                if not addresses:
                    return None
                for address in addresses:
                    try:
                        return socket.create_connection((address, port), timeout=10)
                    except OSError:
                        continue
                return None

            def do_CONNECT(self) -> None:  # noqa: N802 - stdlib name
                parts = urlsplit(f"http://{self.path}")
                host = (parts.hostname or "").lower().rstrip(".")
                try:
                    port = parts.port or 443
                except ValueError:
                    self._refuse(b"400 Bad Request")
                    return
                target = self._connect_target(host, port)
                if target is None:
                    self._refuse(b"403 Forbidden")
                    return
                try:
                    self.send_response_only(200)
                    self.end_headers()
                    self._relay(target)
                except OSError:
                    pass
                finally:
                    target.close()

            def _handle_plain(self) -> None:
                # Absolute-form only: self.path is a full URL. Nuclei
                # sends these for http:// targets via -proxy. Guard the
                # destination through the same path as CONNECT, then
                # forward with an origin-form request line.
                parts = urlsplit(self.path)
                if parts.scheme not in {"http", "https"} or not parts.hostname:
                    self._refuse(b"400 Bad Request")
                    return
                host = parts.hostname.lower().rstrip(".")
                try:
                    port = parts.port or (443 if parts.scheme == "https" else 80)
                except ValueError:
                    self._refuse(b"400 Bad Request")
                    return
                target = self._connect_target(host, port)
                if target is None:
                    self._refuse(b"403 Forbidden")
                    return
                try:
                    origin = parts.path or "/"
                    if parts.query:
                        origin = f"{origin}?{parts.query}"
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._refuse(b"400 Bad Request")
                    target.close()
                    return
                try:
                    request_line = f"{self.command} {origin} HTTP/1.1"
                    head_lines = [request_line]
                    for key, value in self.headers.items():
                        if key.lower() == "proxy-connection":
                            continue
                        head_lines.append(f"{key}: {value}")
                    if not any(k.lower() == "host" for k in self.headers):
                        head_lines.append(
                            f"Host: {host}" + (f":{port}" if port not in {80, 443} else "")
                        )
                    head = "\r\n".join(head_lines) + "\r\n\r\n"
                    target.sendall(head.encode("latin-1", errors="replace"))
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        target.sendall(chunk)
                        remaining -= len(chunk)
                    target.settimeout(_TUNNEL_TIMEOUT_SECONDS)
                    while True:
                        data = target.recv(65536)
                        if not data:
                            break
                        self.wfile.write(data)
                    self.wfile.flush()
                except OSError:
                    pass
                finally:
                    target.close()

            do_GET = _handle_plain  # noqa: N802 - stdlib name
            do_POST = _handle_plain  # noqa: N802 - stdlib name
            do_PUT = _handle_plain  # noqa: N802 - stdlib name
            do_DELETE = _handle_plain  # noqa: N802 - stdlib name
            do_HEAD = _handle_plain  # noqa: N802 - stdlib name

            def _refuse(self, status: bytes) -> None:
                self.wfile.write(b"HTTP/1.0 " + status + b"\r\nContent-Length: 0\r\n\r\n")
                self.wfile.flush()

            def _relay(self, target: socket.socket) -> None:
                client = self.connection
                client.settimeout(_TUNNEL_TIMEOUT_SECONDS)
                target.settimeout(_TUNNEL_TIMEOUT_SECONDS)
                threads: list[threading.Thread] = []

                def pump(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while True:
                            data = src.recv(65536)
                            if not data:
                                break
                            dst.sendall(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                for src, dst in ((client, target), (target, client)):
                    thread = threading.Thread(target=pump, args=(src, dst), daemon=True)
                    thread.start()
                    threads.append(thread)
                for thread in threads:
                    thread.join(timeout=_TUNNEL_TIMEOUT_SECONDS + 5)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
