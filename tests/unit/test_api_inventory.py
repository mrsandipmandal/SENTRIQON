"""API/WebSocket inventory: parsers, contract validation, live WS checks."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
import threading
from collections.abc import Iterator
from contextlib import closing
from typing import Any

import pytest

from sentriqon_api.scanning import egress
from sentriqon_api.scanning.adapters.websocket import WebSocketAdapter
from sentriqon_api.scanning.api_inventory import (
    InventoryDocumentError,
    detect_kind,
    parse_document,
)
from sentriqon_api.scanning.contracts import AdapterUnavailable
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.ws_contract import (
    WebSocketContractError,
    parse_contract,
)
from sentriqon_api.scanning.ws_contract import (
    test_plan as build_test_plan,
)

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Acme", "version": "1.0.0"},
    "servers": [{"url": "http://api.acme.test"}],
    "components": {
        "securitySchemes": {"key": {"type": "apiKey", "in": "query", "name": "api_key"}}
    },
    "paths": {
        "/users": {
            "get": {"responses": {"200": {"description": "ok"}}},
            "post": {
                "security": [{"bearer": []}],
                "responses": {"201": {"description": "created"}},
            },
        }
    },
}


def test_openapi_operations_and_findings() -> None:
    result = parse_document("openapi", json.dumps(OPENAPI))

    names = {op.name for op in result.operations}
    assert names == {"GET /users", "POST /users"}
    assert {op.name: op.auth_required for op in result.operations} == {
        "GET /users": False,
        "POST /users": True,
    }

    titles = {finding.title for finding in result.findings}
    assert "API operations declared without an authentication requirement" in titles
    assert "API server URL uses cleartext HTTP" in titles
    assert "API key authentication is passed in the query string" in titles
    assert all(f.severity in {"info", "low", "medium", "high", "critical"} for f in result.findings)


def test_graphql_sdl_inventory() -> None:
    sdl = """
    type Query { user(id: ID!): User  users: [User] }
    type Mutation { deleteUser(id: ID!): Boolean }
    type User { id: ID! email: String }
    """
    assert detect_kind(sdl) == "graphql"

    result = parse_document("graphql", sdl)

    names = {op.name for op in result.operations}
    assert {"Query.user", "Query.users", "Mutation.deleteUser"} <= names
    assert any("GraphQL mutation surface" in f.title for f in result.findings)


def test_proto_inventory() -> None:
    proto = """
    syntax = "proto3";
    service Users {
      rpc GetUser (UserRequest) returns (User);
      rpc DeleteUser (UserRequest) returns (Empty);
    }
    """
    assert detect_kind(proto) == "proto"

    result = parse_document("proto", proto)

    assert {op.name for op in result.operations} == {"Users/GetUser", "Users/DeleteUser"}
    assert result.findings[0].severity == "info"


def test_yaml_openapi_parses_and_gives_operations() -> None:
    yaml_text = (
        "openapi: 3.0.3\n"
        "info: {title: T, version: '1'}\n"
        "paths:\n"
        "  /items:\n"
        "    get:\n"
        "      operationId: listItems\n"
    )
    result = parse_document("openapi", yaml_text)
    assert [op.name for op in result.operations] == ["GET /items"]
    assert result.kind == "openapi"


def test_empty_document_is_refused() -> None:
    with pytest.raises(InventoryDocumentError):
        parse_document("openapi", "   ")


def test_ws_contract_requires_steps_and_ws_url() -> None:
    with pytest.raises(WebSocketContractError):
        parse_contract({"url": "https://acme.test/ws", "steps": [{"send": "x"}]})
    with pytest.raises(WebSocketContractError):
        parse_contract({"url": "wss://acme.test/ws", "steps": []})


def test_ws_test_plan_maps_checks_to_standards() -> None:
    contract = parse_contract(
        {
            "url": "wss://acme.test/ws",
            "origin": "https://acme.test",
            "require_auth": True,
            "steps": [
                {
                    "name": "subscribe-own",
                    "send": '{"op":"sub","room":"own"}',
                    "expect_contains": "ok",
                },
                {
                    "name": "subscribe-other",
                    "send": '{"op":"sub","room":"other"}',
                    "expect_denied": True,
                },
            ],
        }
    )

    plan = build_test_plan(contract)
    checks = {item["check"] for item in plan}

    assert {"ws.handshake.auth", "ws.handshake.origin", "ws.message.size"} <= checks
    assert "ws.step.subscribe-other" in checks
    assert all(item["standards"] for item in plan)


# --------------------------------------------------------------------------- #
# Live checks against a fixture server bound to loopback
# --------------------------------------------------------------------------- #


class FixtureServer:
    """Minimal RFC 6455 endpoint used only by tests."""

    def __init__(
        self,
        *,
        require_auth: bool = False,
        enforce_origin: bool = False,
        echo: bool = True,
        max_message_bytes: int = 65_536,
    ) -> None:
        self.require_auth = require_auth
        self.enforce_origin = enforce_origin
        self.echo = echo
        self.max_message_bytes = max_message_bytes
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> FixtureServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        with closing(self._sock):
            pass
        self._thread.join(timeout=2)

    def keep_alive(self) -> None:
        """Accept connections until stopped (single request per connection)."""
        self._thread.join()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with closing(conn):
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n")[0].decode("latin-1")
            lines = head.split("\r\n")
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            if self.require_auth and "authorization" not in headers:
                conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                return
            origin = headers.get("origin", "")
            if self.enforce_origin and origin and "sentriqon-origin-check" in origin:
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            accept = base64.b64encode(
                hashlib.sha1(  # noqa: S324 - RFC 6455 requires SHA-1 here
                    (headers["sec-websocket-key"] + _GUID).encode()
                ).digest()
            ).decode()
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept.encode() + b"\r\n\r\n"
            )
            while True:
                opcode, payload = self._read_frame(conn)
                if opcode is None or opcode == 0x8:
                    return
                if self.echo:
                    conn.sendall(
                        self._frame(payload if len(payload) <= self.max_message_bytes else b"")
                    )

    def _read_frame(self, conn: socket.socket) -> tuple[int | None, bytes]:
        head = conn.recv(2)
        if len(head) < 2:
            return None, b""
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = int.from_bytes(conn.recv(2), "big")
        elif length == 127:
            length = int.from_bytes(conn.recv(8), "big")
        mask = conn.recv(4) if masked else b""
        payload = b""
        while len(payload) < length:
            chunk = conn.recv(length - len(payload))
            if not chunk:
                return None, b""
            payload += chunk
        if masked:
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        return opcode, payload

    @staticmethod
    def _frame(payload: bytes) -> bytes:
        length = len(payload)
        if length < 126:
            return bytes([0x81, length]) + payload
        if length < 65_536:
            return bytes([0x81, 126]) + length.to_bytes(2, "big") + payload
        return bytes([0x81, 127]) + length.to_bytes(8, "big") + payload


@pytest.fixture()
def loopback_everywhere(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Lab-only: allow the loopback fixture server past the egress guard."""
    monkeypatch.setattr(egress, "ip_is_blocked", lambda ip, allow_private=False: False)
    yield


def _guard(port: int) -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"127.0.0.1"}),
        url_prefixes=(),
        allowed_ports=frozenset({port}),
    )


def _job(contract: dict[str, Any], *, environment: str = "lab") -> Any:
    from sentriqon_api.scanning.contracts import JobSpec

    return JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="safe_active",
        environment=environment,
        hosts=("127.0.0.1",),
        url_prefixes=(),
        ports=(),
        allowed_test_categories=("web",),
        max_requests_per_second=2,
        max_concurrency=1,
        max_duration_seconds=30,
        ws_contract=contract,
    )


def test_ws_adapter_requires_a_contract() -> None:
    with pytest.raises(ValueError):
        WebSocketAdapter().validate_config(_job({}))


def test_ws_adapter_reports_missing_authentication(loopback_everywhere: None) -> None:
    with FixtureServer(require_auth=False) as server:
        contract = {
            "url": f"ws://127.0.0.1:{server.port}/ws",
            "require_auth": True,
            "reject_foreign_origin": True,
            "steps": [{"name": "ping", "send": "ping", "expect_contains": "ping"}],
        }
        findings = WebSocketAdapter().execute(_job(contract), _guard(server.port))

    titles = {finding.title for finding in findings}
    assert "WebSocket handshake succeeds without credentials" in titles
    assert "WebSocket handshake accepts an arbitrary Origin" in titles
    assert all(f.confidence in {"confirmed", "high", "medium", "low"} for f in findings)


def test_ws_adapter_passes_when_auth_and_origin_are_enforced(
    loopback_everywhere: None,
) -> None:
    with FixtureServer(require_auth=True, enforce_origin=True) as server:
        contract = {
            "url": f"ws://127.0.0.1:{server.port}/ws",
            "origin": "https://app.acme.test",
            "auth_header": "Authorization",
            "auth_value": "Bearer test-token",
            "require_auth": True,
            "reject_foreign_origin": True,
            "steps": [{"name": "ping", "send": "ping", "expect_contains": "ping"}],
        }
        findings = WebSocketAdapter().execute(_job(contract), _guard(server.port))

    assert not any("without credentials" in f.title for f in findings)
    assert not any("arbitrary Origin" in f.title for f in findings)


def test_ws_adapter_reports_cleartext_outside_lab(loopback_everywhere: None) -> None:
    with FixtureServer() as server:
        contract = {
            "url": f"ws://127.0.0.1:{server.port}/ws",
            "require_auth": False,
            "reject_foreign_origin": False,
            "steps": [{"name": "ping", "send": "ping", "expect_contains": "ping"}],
        }
        findings = WebSocketAdapter().execute(
            _job(contract, environment="production"), _guard(server.port)
        )

    assert any("cleartext ws://" in f.title for f in findings)


def test_ws_adapter_flags_documented_denial_returning_data(loopback_everywhere: None) -> None:
    with FixtureServer() as server:
        contract = {
            "url": f"ws://127.0.0.1:{server.port}/ws",
            "require_auth": False,
            "reject_foreign_origin": False,
            "steps": [{"name": "other-tenant-room", "send": "room=other", "expect_denied": True}],
        }
        findings = WebSocketAdapter().execute(_job(contract), _guard(server.port))

    assert any("denial was documented" in f.title for f in findings)
    assert any(f.cwe_ids == ["CWE-639", "CWE-285"] for f in findings)


def test_schemathesis_is_unavailable_without_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    from sentriqon_api.scanning.adapters.schemathesis import SchemathesisAdapter

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.schemathesis.toolchain_status", lambda pid: (None, None)
    )

    assert SchemathesisAdapter().health().available is False
    with pytest.raises(AdapterUnavailable):
        SchemathesisAdapter().build_argv(_job({}), "/tmp/out")


def test_schemathesis_junit_parser() -> None:
    from sentriqon_api.scanning.adapters.schemathesis import parse_schemathesis_junit

    junit = """<?xml version="1.0"?>
    <testsuite>
      <testcase name="GET /users [200]">
        <failure message="Expected 200 but got 500">boom</failure>
      </testcase>
      <testcase name="POST /users [201]" />
    </testsuite>
    """
    findings = parse_schemathesis_junit(junit, base_url="https://api.acme.test")

    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].affected_location == "https://api.acme.test/users"
