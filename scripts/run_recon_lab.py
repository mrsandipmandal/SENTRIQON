#!/usr/bin/env python3
"""Run the recon and discovery adapters against a local HTTP lab fixture.

The script starts a small HTTP fixture on a non-loopback LAN IPv4 address,
then runs the real adapter ``execute()`` path through the existing sandbox
and ``ScopedProxy`` with ``allow_private=True`` and ``environment=lab``.
It does not scan any third-party target. The fixture routes match ADR-0029
and ADR-0030: ``/``, ``/admin`` -> ``/admin/``, ``/backups`` ->
``/backups/``, ``/admin/``, ``/admin/index.html``, ``/api/health``,
``/backups/``, ``/docs``, ``/login``, ``/health``, ``/robots.txt``,
``/.git/HEAD`` and ``/.env``; other paths return 404.

Examples:
    uv run python scripts/run_recon_lab.py
    uv run python scripts/run_recon_lab.py --host 192.168.1.19 --port 18080
    uv run python scripts/run_recon_lab.py --adapter httpx --adapter ffuf
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import shutil
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.scanning.contracts import JobSpec  # noqa: E402
from sentriqon_api.scanning.egress import EgressGuard, ip_is_blocked  # noqa: E402
from sentriqon_api.scanning.registry import get_adapter  # noqa: E402
from sentriqon_api.scanning.sandbox import MAX_RUN_SECONDS  # noqa: E402

ADAPTERS = (
    "subfinder",
    "httpx",
    "naabu",
    "katana",
    "nikto",
    "whatweb",
    "ffuf",
    "gobuster",
)

_REDIRECTS = {"/admin": "/admin/", "/backups": "/backups/"}

_ROUTES: dict[str, tuple[int, str, bytes]] = {
    "/": (
        200,
        "text/html; charset=utf-8",
        b"<!doctype html><html><head><title>Sentriqon Lab</title></head>"
        b'<body><a href="/admin">admin</a><a href="/api/health">api</a></body></html>',
    ),
    "/admin/": (200, "text/html; charset=utf-8", b"<html><title>Admin</title>admin</html>"),
    "/admin/index.html": (
        200,
        "text/html; charset=utf-8",
        b"<html><title>Admin index</title>admin</html>",
    ),
    "/api/health": (200, "application/json", b'{"status":"ok","lab":true}'),
    "/backups/": (200, "text/html; charset=utf-8", b"<html><title>Backups</title>backups</html>"),
    "/docs": (200, "text/html; charset=utf-8", b"<html><title>Docs</title>docs</html>"),
    "/login": (200, "text/html; charset=utf-8", b"<html><title>Login</title>login</html>"),
    "/health": (200, "text/plain; charset=utf-8", b"ok\n"),
    "/robots.txt": (
        200,
        "text/plain; charset=utf-8",
        b"User-agent: *\nDisallow: /admin\nDisallow: /backups\n",
    ),
    "/.git/HEAD": (200, "text/plain; charset=utf-8", b"ref: refs/heads/main\n"),
    "/.env": (200, "text/plain; charset=utf-8", b"LAB_FIXTURE_ONLY=true\n"),
}
_NOT_FOUND = (404, "text/plain; charset=utf-8", b"not found\n")


class LabFixtureHandler(BaseHTTPRequestHandler):
    """Small deterministic lab fixture with the ADR-0029/0030 route shape."""

    server_version = "SentriqonLab/1.0"
    sys_version = ""

    def _respond(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self) -> None:
        path = urlsplit(self.path).path
        if path in _REDIRECTS:
            self._respond(301, "text/html; charset=utf-8", b"", (("Location", _REDIRECTS[path]),))
            return
        status, content_type, body = _ROUTES.get(path, _NOT_FOUND)
        self._respond(status, content_type, body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler name
        self._handle()

    def do_OPTIONS(self) -> None:  # noqa: N802 - stdlib handler name
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib name
        return None


@contextmanager
def _lab_server(host: str, port: int) -> Iterator[int]:
    server = ThreadingHTTPServer((host, port), LabFixtureHandler)
    server.daemon_threads = True
    actual_port = int(server.server_address[1])
    thread = threading.Thread(
        target=server.serve_forever,
        name="sentriqon-lab-fixture",
        daemon=True,
    )
    thread.start()
    try:
        yield actual_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _detect_lan_ip() -> str:
    candidates: list[str] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for target in ("192.0.2.1", "10.255.255.255"):
            try:
                sock.connect((target, 9))
            except OSError:
                continue
            candidates.append(str(sock.getsockname()[0]))
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(str(info[4][0]))
    except OSError:
        pass
    for raw in candidates:
        try:
            address = ipaddress.IPv4Address(raw)
        except ipaddress.AddressValueError:
            continue
        if not ip_is_blocked(address, allow_private=True):
            return str(address)
    raise SystemExit("could not detect a non-loopback LAN IPv4 address; pass --host")


def _lab_host(raw: str) -> str:
    try:
        address = ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError as exc:
        raise SystemExit(f"--host must be an IPv4 address, got {raw!r}") from exc
    if ip_is_blocked(address, allow_private=True):
        raise SystemExit(f"{raw} is blocked by EgressGuard; use a non-loopback LAN IPv4 address")
    return str(address)


def _job(host: str, port: int, rate_limit: int, duration: int) -> JobSpec:
    url = f"http://{host}:{port}/"
    return JobSpec(
        scan_id="lab-recon-discovery",
        tenant_id="lab",
        target_id="lab-fixture",
        profile="safe_active",
        environment="lab",
        hosts=(host,),
        url_prefixes=(url,),
        ports=(port,),
        allowed_test_categories=("web", "network"),
        max_requests_per_second=rate_limit,
        max_concurrency=1,
        max_duration_seconds=duration,
        allow_private=True,
    )


def _guard(host: str, port: int) -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({host}),
        url_prefixes=(f"http://{host}:{port}/",),
        allowed_ports=frozenset({port, 443}),
        allow_private=True,
    )


def _tools_dir(raw: Path | None) -> Path:
    if raw is not None:
        return raw.expanduser()
    env = os.environ.get("SENTRIQON_TOOLS_DIR", "")
    return Path(env).expanduser() if env else Path.home() / ".local" / "sentriqon-tools"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run recon/discovery adapters against a local HTTP lab fixture."
    )
    parser.add_argument(
        "--host",
        default=None,
        help="non-loopback LAN IPv4 address for the fixture (default: auto-detect)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=18080,
        help="fixture port; 0 chooses a free port (default: 18080)",
    )
    parser.add_argument(
        "--adapter",
        action="append",
        choices=ADAPTERS,
        help="run only this adapter (repeatable); default runs all eight",
    )
    parser.add_argument(
        "--tools-dir",
        type=Path,
        default=None,
        help="pinned tools folder (default: SENTRIQON_TOOLS_DIR or ~/.local/sentriqon-tools)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=4,
        help="max requests per second for the lab job (default: 4)",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=120,
        help="max seconds per adapter run (default: 120)",
    )
    args = parser.parse_args(argv)

    if not 1 <= args.rate_limit <= 100:
        parser.error("--rate-limit must be between 1 and 100")
    if not 1 <= args.duration <= MAX_RUN_SECONDS:
        parser.error(f"--duration must be between 1 and {MAX_RUN_SECONDS}")

    tools_dir = _tools_dir(args.tools_dir)
    if not tools_dir.is_dir():
        parser.error(f"tools dir not found: {tools_dir}; run scripts/install_pinned_tools.py")
    os.environ["SENTRIQON_TOOLS_DIR"] = str(tools_dir)

    if load_settings().sandbox_binary_tools:
        missing = [name for name in ("bwrap", "systemd-run") if shutil.which(name) is None]
        if missing:
            parser.error(f"sandbox prerequisites missing on PATH: {', '.join(missing)}")

    host = _lab_host(args.host if args.host is not None else _detect_lan_ip())
    selected = [name for name in ADAPTERS if args.adapter is None or name in args.adapter]

    with _lab_server(host, args.port) as port:
        job = _job(host, port, args.rate_limit, args.duration)
        guard = _guard(host, port)
        print(f"fixture=http://{host}:{port}/ environment=lab allow_private=true")
        print(f"tools_dir={tools_dir}")
        failures = 0
        for name in selected:
            adapter = get_adapter(name)
            health = adapter.health()
            print(f"{name}: health available={health.available} version={health.version}")
            if not health.available:
                failures += 1
                print(f"{name}: error {health.detail}")
                continue
            started = time.monotonic()
            try:
                findings = adapter.execute(job, guard)
            except Exception as exc:  # noqa: BLE001 - keep the lab run going
                failures += 1
                print(f"{name}: error {type(exc).__name__}: {exc}")
                continue
            elapsed = time.monotonic() - started
            categories = ",".join(sorted({finding.category for finding in findings})) or "-"
            print(
                f"{name}: ok findings={len(findings)} seconds={elapsed:.1f} categories={categories}"
            )
    if failures:
        print(f"lab run failed for {failures} adapter(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
