"""WebSocket message contract, test plan and a minimal RFC 6455 client.

Spec §5.3 is explicit: business-level WebSocket authorization cannot be
discovered automatically. It needs a documented message contract or a
customer-supplied test workflow. This module holds that contract, turns it into
an evidence-mapped message-level test plan, and provides the narrow client the
adapter needs (handshake, one text frame out, one frame back).
"""

from __future__ import annotations

import base64
import hashlib
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sentriqon_api.scanning.egress import EgressGuard

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_OP_TEXT = 0x1
_OP_BINARY = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA


class WebSocketContractError(ValueError):
    """The supplied contract is not usable."""


class WebSocketError(RuntimeError):
    """Transport failure while exercising the contract."""


@dataclass(frozen=True)
class MessageStep:
    """One documented exchange: send this, expect that."""

    name: str
    send: str
    expect_contains: str = ""
    expect_denied: bool = False
    channel: str = ""


@dataclass(frozen=True)
class WebSocketContract:
    url: str
    origin: str = ""
    auth_header: str = ""
    auth_value: str = ""
    max_message_bytes: int = 65_536
    require_auth: bool = True
    reject_foreign_origin: bool = True
    steps: tuple[MessageStep, ...] = ()


def parse_contract(data: dict[str, Any]) -> WebSocketContract:
    if not isinstance(data, dict):
        raise WebSocketContractError("contract must be a JSON object")
    url = str(data.get("url", "")).strip()
    if not url.startswith(("ws://", "wss://")):
        raise WebSocketContractError("contract.url must be a ws:// or wss:// URL")
    raw_steps = data.get("steps", [])
    if not isinstance(raw_steps, list) or not raw_steps:
        raise WebSocketContractError("contract.steps must be a non-empty list")
    steps: list[MessageStep] = []
    for index, item in enumerate(raw_steps):
        if not isinstance(item, dict):
            raise WebSocketContractError(f"steps[{index}] must be an object")
        send = item.get("send")
        if not isinstance(send, str) or not send:
            raise WebSocketContractError(f"steps[{index}].send must be a non-empty string")
        steps.append(
            MessageStep(
                name=str(item.get("name") or f"step-{index + 1}"),
                send=send,
                expect_contains=str(item.get("expect_contains", "")),
                expect_denied=bool(item.get("expect_denied", False)),
                channel=str(item.get("channel", "")),
            )
        )
    return WebSocketContract(
        url=url,
        origin=str(data.get("origin", "")),
        auth_header=str(data.get("auth_header", "")),
        auth_value=str(data.get("auth_value", "")),
        max_message_bytes=int(data.get("max_message_bytes", 65_536)),
        require_auth=bool(data.get("require_auth", True)),
        reject_foreign_origin=bool(data.get("reject_foreign_origin", True)),
        steps=tuple(steps),
    )


def test_plan(contract: WebSocketContract) -> list[dict[str, Any]]:
    """Message-level test plan with the standard each check maps to (§5.3)."""
    plan: list[dict[str, Any]] = [
        {
            "check": "ws.handshake.tls",
            "description": "Connection uses TLS; credentials are not sent in clear text.",
            "standards": ["OWASP-ASVS-5.0:12.1.1", "CWE-319"],
            "evidence": "handshake scheme",
        },
        {
            "check": "ws.handshake.auth",
            "description": "Unauthenticated handshake is rejected when the contract requires auth.",
            "standards": ["OWASP-ASVS-5.0:4.1.1", "CWE-306"],
            "evidence": "HTTP status of the unauthenticated handshake",
        },
        {
            "check": "ws.handshake.origin",
            "description": "Handshake rejects an Origin outside the documented allowlist.",
            "standards": ["OWASP-ASVS-5.0:14.5.3", "CWE-346"],
            "evidence": "handshake status for a foreign Origin",
        },
        {
            "check": "ws.message.schema",
            "description": "Documented messages produce the documented response shape.",
            "standards": ["OWASP-ASVS-5.0:14.4.1"],
            "evidence": "sent and received frame payloads",
        },
        {
            "check": "ws.message.authorization",
            "description": "Messages the contract marks as denied do not return data.",
            "standards": ["OWASP-API-1:2023", "CWE-639", "CWE-285"],
            "evidence": "response for each expect_denied step",
        },
        {
            "check": "ws.message.size",
            "description": "Frames larger than the documented limit are refused.",
            "standards": ["CWE-770", "CWE-400"],
            "evidence": "outcome of an oversized frame",
        },
    ]
    for step in contract.steps:
        plan.append(
            {
                "check": f"ws.step.{step.name}",
                "description": f"Send {step.name}"
                + (f" on {step.channel}" if step.channel else ""),
                "standards": ["OWASP-ASVS-5.0:4.2.1"],
                "evidence": "documented exchange",
                "expect_denied": step.expect_denied,
            }
        )
    return plan


# --------------------------------------------------------------------------- #
# Minimal RFC 6455 client
# --------------------------------------------------------------------------- #


@dataclass
class HandshakeResult:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    detail: str = ""


class WebSocketConnection:
    """One handshaken connection. Not thread-safe by design."""

    def __init__(self, sock: socket.socket, buffer: bytes = b"") -> None:
        self._sock = sock
        self._buffer = buffer

    def _recv(self, size: int) -> bytes:
        chunk = self._sock.recv(size)
        if not chunk:
            raise WebSocketError("connection closed by peer")
        return chunk

    def _read_exact(self, size: int) -> bytes:
        while len(self._buffer) < size:
            self._buffer += self._recv(max(size - len(self._buffer), 1024))
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65_536:
            header.append(0x80 | 126)
            header += struct.pack("!H", length)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", length)
        mask = struct.pack("!I", 0x5A5A5A5A)
        masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        self._sock.sendall(bytes(header) + mask + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(_OP_TEXT, text.encode("utf-8"))

    def receive(self, *, timeout: float = 5.0) -> tuple[int, bytes]:
        """Return (opcode, payload) for the next data frame, answering pings."""
        self._sock.settimeout(timeout)
        while True:
            first, second = self._read_exact(2)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length) if length else b""
            if masked and mask:
                payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
            if opcode == _OP_PING:
                self._send_frame(_OP_PONG, payload)
                continue
            return opcode, payload

    def close(self) -> None:
        try:
            self._send_frame(_OP_CLOSE, b"")
        except OSError:
            pass
        finally:
            try:
                self._sock.close()
            except OSError:
                pass


def _ws_default_port(parts: Any) -> int:
    return 443 if parts.scheme == "wss" else 80


def _target(url: str, guard: EgressGuard) -> tuple[str, int, str, bool]:
    """Egress-check ``url`` and return (host, port, path, use_tls)."""
    guard.check_url(url)  # raises EgressDenied before any socket is opened
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port or _ws_default_port(parts)
    except ValueError as exc:
        raise WebSocketError("invalid port in contract URL") from exc
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return host, port, path, parts.scheme == "wss"


def handshake(
    contract: WebSocketContract,
    guard: EgressGuard,
    *,
    origin: str | None = None,
    include_auth: bool = True,
    timeout: float = 5.0,
) -> tuple[HandshakeResult, WebSocketConnection | None]:
    """Perform one handshake. Returns the status and, on 101, the connection."""
    host, port, path, use_tls = _target(contract.url, guard)
    key = base64.b64encode(hashlib.sha256(bytes(range(16))).digest()).decode()
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    chosen_origin = contract.origin if origin is None else origin
    if chosen_origin:
        lines.append(f"Origin: {chosen_origin}")
    if include_auth and contract.auth_header and contract.auth_value:
        lines.append(f"{contract.auth_header}: {contract.auth_value}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

    raw = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    try:
        raw.sendall(request)
        raw.settimeout(timeout)
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = raw.recv(4096)
            if not chunk:
                break
            response += chunk
    except OSError as exc:
        raw.close()
        raise WebSocketError(f"handshake failed: {exc}") from exc

    head, _, tail = response.partition(b"\r\n\r\n")
    header_lines = head.decode("latin-1").split("\r\n")
    status_line = header_lines[0] if header_lines else ""
    try:
        status = int(status_line.split(" ")[1])
    except (IndexError, ValueError):
        raw.close()
        raise WebSocketError(f"malformed handshake response: {status_line[:80]!r}") from None
    headers = {}
    for line in header_lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()

    if status != 101:
        raw.close()
        return HandshakeResult(status=status, headers=headers, detail=status_line), None

    expected = base64.b64encode(
        hashlib.sha1((key + _GUID).encode()).digest()  # noqa: S324 - protocol requirement
    ).decode()
    if headers.get("sec-websocket-accept") != expected:
        raw.close()
        return (
            HandshakeResult(status=101, headers=headers, detail="invalid Sec-WebSocket-Accept"),
            None,
        )
    return HandshakeResult(status=101, headers=headers), WebSocketConnection(raw, tail)
