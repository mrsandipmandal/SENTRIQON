"""Scoped egress proxy for network tools (spec §8.3, §9.4, ADR-0020).

A host-side proxy pair that only forwards connections to destinations
the ``EgressGuard`` allows. Network tools run inside the bubblewrap
sandbox with ``--share-net`` (they share the host network namespace, so
they can reach this proxy on localhost) and are pointed at one of the
two loopback listeners:

- an HTTP proxy (``proxy.url``): CONNECT tunnels for TLS and
  absolute-form plain HTTP for cleartext;
- a SOCKS5 CONNECT proxy (``proxy.socks_url``): used by tools whose
  only proxy option is SOCKS5 (naabu ``-proxy``).

Both listeners re-check the destination through ``guard.check_url``
before connecting and resolve DNS themselves so a rebuild cannot swap
the address after the check. Out-of-scope destinations are refused
(HTTP 403, SOCKS5 reply 0x02).

Limits (lab slice, ADR-0020):

- Loopback only, no authentication, one scan lifetime. The sandbox
  shares the host network namespace, so a tool could in theory talk to
  other localhost services; the guard here still blocks every
  non-scope destination through the proxy, and the sandbox filesystem
  isolation limits the rest.
- One destination check per HTTP request or per SOCKS5 CONNECT.
  Redirects inside the tunnel are the tool's own business; the guard
  already approved the host.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from sentriqon_api.scanning.egress import EgressDenied, EgressGuard

#: Socket timeout for one proxied tunnel, seconds.
_TUNNEL_TIMEOUT_SECONDS = 120.0

logger = logging.getLogger(__name__)


def _audit_event(
    audit: object | None, event: str, destination: str, *, reason: str | None = None
) -> None:
    """Record one proxy audit event; never raise."""
    payload: dict[str, str] = {"event": event, "destination": destination}
    if reason is not None:
        payload["reason"] = reason
    if audit is None:
        return
    try:
        if callable(audit):
            audit(payload)
        elif hasattr(audit, "append"):
            audit.append(payload)
    except Exception:  # noqa: BLE001 - audit must never break proxying
        logger.debug("proxy audit sink failed", exc_info=True)


def _guarded_connect(
    guard: EgressGuard,
    host: str,
    port: int,
    *,
    audit: object | None = None,
    audit_logger: logging.Logger | None = None,
) -> socket.socket | None:
    """Guard-check one destination and connect to a pinned address.

    The guard is the first gate. Every refusal and every allowed destination
    is audit-logged so redirect targets that tools follow through the proxy
    are visible even when they are inside a CONNECT tunnel.
    """
    log = audit_logger or logger
    scheme = "https" if port == 443 else "http"
    url = f"{scheme}://{host}:{port}/"
    destination = f"{host}:{port}"
    try:
        guard.check_url(url)
    except EgressDenied as exc:
        log.warning("scoped proxy refused destination %s (%s)", destination, exc.code)
        _audit_event(audit, "destination_refused", destination, reason=exc.code)
        return None
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        addresses = guard.resolver(host)
    if not addresses:
        log.warning("scoped proxy refused destination %s (dns_resolution_empty)", destination)
        _audit_event(audit, "destination_refused", destination, reason="dns_resolution_empty")
        return None
    for address in addresses:
        try:
            connection = socket.create_connection((address, port), timeout=10)
        except OSError:
            continue
        else:
            log.info("scoped proxy allowed destination %s", destination)
            _audit_event(audit, "destination_allowed", destination)
            return connection
    log.warning("scoped proxy could not connect to destination %s", destination)
    _audit_event(audit, "destination_connection_failed", destination)
    return None


def _relay(client: socket.socket, target: socket.socket) -> None:
    """Pump bytes both ways until either side closes."""
    client.settimeout(_TUNNEL_TIMEOUT_SECONDS)
    target.settimeout(_TUNNEL_TIMEOUT_SECONDS)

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

    threads: list[threading.Thread] = []
    for src, dst in ((client, target), (target, client)):
        thread = threading.Thread(target=pump, args=(src, dst), daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join(timeout=_TUNNEL_TIMEOUT_SECONDS + 5)


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            return b""
        data += chunk
    return data


class _SocksHandler(socketserver.BaseRequestHandler):
    """Minimal SOCKS5 CONNECT handler (RFC 1928, no auth, IPv4/domain/IPv6)."""

    def handle(self) -> None:
        conn: socket.socket = self.request
        guard: EgressGuard = self.server.guard  # type: ignore[attr-defined]
        try:
            head = _recv_exact(conn, 2)
            if len(head) < 2 or head[0] != 5:
                return
            methods = _recv_exact(conn, head[1])
            if not methods:
                return
            conn.sendall(b"\x05\x00")
            req = _recv_exact(conn, 4)
            if len(req) < 4 or req[0] != 5 or req[1] != 1:
                conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                return
            atyp = req[3]
            if atyp == 1:
                raw = _recv_exact(conn, 4)
                if len(raw) < 4:
                    return
                host = socket.inet_ntoa(raw)
            elif atyp == 3:
                size = _recv_exact(conn, 1)
                if not size:
                    return
                raw = _recv_exact(conn, size[0])
                if len(raw) < size[0]:
                    return
                host = raw.decode("ascii", errors="replace").lower().rstrip(".")
            elif atyp == 4:
                raw = _recv_exact(conn, 16)
                if len(raw) < 16:
                    return
                host = socket.inet_ntop(socket.AF_INET6, raw)
            else:
                conn.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
                return
            raw_port = _recv_exact(conn, 2)
            if len(raw_port) < 2:
                return
            port = int.from_bytes(raw_port, "big")
            target = _guarded_connect(
                guard,
                host,
                port,
                audit=getattr(self.server, "audit", None),
                audit_logger=getattr(self.server, "audit_logger", None),
            )
            if target is None:
                conn.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)
                return
            try:
                conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                _relay(conn, target)
            finally:
                target.close()
        except OSError:
            pass


class _SocksServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ScopedProxy:
    """One-shot loopback HTTP + SOCKS5 proxy scoped by an EgressGuard."""

    def __init__(
        self,
        guard: EgressGuard,
        *,
        audit_log: object | None = None,
        audit: object | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._guard = guard
        self._audit_sink = audit_log if audit_log is not None else audit
        self._logger = logger or globals()["logger"]
        self.audit_events: list[dict[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._socks: _SocksServer | None = None
        self._socks_thread: threading.Thread | None = None
        self.port: int = 0
        self.socks_port: int = 0

    def _record_audit(self, event: dict[str, str]) -> None:
        self.audit_events.append(event)
        sink = self._audit_sink
        if sink is None:
            return
        if callable(sink):
            try:
                sink(event)
            except Exception:  # noqa: BLE001 - audit must never break proxying
                self._logger.debug("proxy audit sink failed", exc_info=True)
            return
        if hasattr(sink, "append"):
            try:
                sink.append(event)
            except Exception:  # noqa: BLE001 - audit must never break proxying
                self._logger.debug("proxy audit sink failed", exc_info=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def socks_url(self) -> str:
        return f"127.0.0.1:{self.socks_port}"

    def __enter__(self) -> ScopedProxy:
        guard = self._guard

        class _Handler(BaseHTTPRequestHandler):
            # HTTP/1.0 keeps the tunnel simple: one request, then raw bytes.
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
                return None

            def do_CONNECT(self) -> None:  # noqa: N802 - stdlib name
                parts = urlsplit(f"http://{self.path}")
                host = (parts.hostname or "").lower().rstrip(".")
                try:
                    port = parts.port or 443
                except ValueError:
                    self._refuse(b"400 Bad Request")
                    return
                target = _guarded_connect(
                    guard,
                    host,
                    port,
                    audit=getattr(self.server, "audit", None),
                    audit_logger=getattr(self.server, "audit_logger", None),
                )
                if target is None:
                    self._refuse(b"403 Forbidden")
                    return
                try:
                    self.send_response_only(200)
                    self.end_headers()
                    _relay(self.connection, target)
                except OSError:
                    pass
                finally:
                    target.close()

            def _handle_plain(self) -> None:
                # Absolute-form only: self.path is a full URL. Tools send
                # these for http:// targets via the proxy. Guard the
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
                target = _guarded_connect(
                    guard,
                    host,
                    port,
                    audit=getattr(self.server, "audit", None),
                    audit_logger=getattr(self.server, "audit_logger", None),
                )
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

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.guard = guard  # type: ignore[attr-defined]
        self._server.audit = self._record_audit  # type: ignore[attr-defined]
        self._server.audit_logger = self._logger  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._socks = _SocksServer(("127.0.0.1", 0), _SocksHandler)
        self._socks.guard = guard  # type: ignore[attr-defined]
        self._socks.audit = self._record_audit  # type: ignore[attr-defined]
        self._socks.audit_logger = self._logger  # type: ignore[attr-defined]
        self.socks_port = int(self._socks.server_address[1])
        self._socks_thread = threading.Thread(target=self._socks.serve_forever, daemon=True)
        self._socks_thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._socks is not None:
            self._socks.shutdown()
            self._socks.server_close()
            self._socks = None
        if self._socks_thread is not None:
            self._socks_thread.join(timeout=5)
            self._socks_thread = None
