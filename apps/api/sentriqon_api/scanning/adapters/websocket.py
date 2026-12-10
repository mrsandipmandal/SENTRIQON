"""WebSocket adapter driven by a documented message contract (spec §5.3).

Automated discovery alone cannot establish business-level WebSocket
authorization, so this adapter refuses to run without a contract and only
reports what the documented workflow demonstrates.
"""

from __future__ import annotations

from typing import Any

from sentriqon_api.scanning.contracts import (
    AdapterHealth,
    JobSpec,
    RawFinding,
    ScannerAdapter,
)
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.ws_contract import (
    MessageStep,
    WebSocketContract,
    WebSocketError,
    handshake,
    parse_contract,
    test_plan,
)

_FOREIGN_ORIGIN = "https://sentriqon-origin-check.invalid"


class WebSocketAdapter(ScannerAdapter):
    plugin_id = "websocket"
    name = "Sentriqon WebSocket contract tester"
    version = "1.0.0"
    asset_types = ("web", "api")
    capabilities = ("websocket_handshake", "websocket_message_contract")

    def health(self) -> AdapterHealth:
        return AdapterHealth(self.plugin_id, True, self.version, "in-process RFC 6455 client")

    def validate_config(self, job: JobSpec) -> None:
        if not job.ws_contract:
            raise ValueError(
                "the websocket adapter requires a documented message contract "
                "(spec §5.3); automated discovery is not sufficient"
            )
        parse_contract(job.ws_contract)

    def prepare_job(self, job: JobSpec) -> dict[str, Any]:
        contract = parse_contract(job.ws_contract or {})
        return {"url": contract.url, "steps": len(contract.steps)}

    def execute(self, job: JobSpec, guard: EgressGuard) -> list[RawFinding]:
        contract = parse_contract(job.ws_contract or {})
        guard.check_url(contract.url)
        findings: list[RawFinding] = []

        if contract.url.startswith("ws://") and job.environment not in {"lab", "local"}:
            findings.append(
                RawFinding(
                    title="WebSocket endpoint uses cleartext ws://",
                    category="transport_security",
                    severity="high",
                    confidence="high",
                    affected_location=contract.url,
                    description="Test credentials and messages travel unencrypted over ws://.",
                    cwe_ids=["CWE-319"],
                    standard_refs=["OWASP-ASVS-5.0:12.1.1"],
                    evidence=f"contract url: {contract.url}",
                )
            )

        findings.extend(self._check_unauthenticated(contract, guard))
        findings.extend(self._check_origin(contract, guard))
        findings.extend(self._check_oversize(contract, guard))
        findings.extend(self._check_steps(contract, guard))
        return findings

    # -- checks ---------------------------------------------------------- #

    def _check_unauthenticated(
        self, contract: WebSocketContract, guard: EgressGuard
    ) -> list[RawFinding]:
        if not contract.require_auth:
            return []
        result, connection = handshake(contract, guard, include_auth=False)
        if connection is not None:
            connection.close()
        if result.status == 101:
            return [
                RawFinding(
                    title="WebSocket handshake succeeds without credentials",
                    category="authentication",
                    severity="high",
                    confidence="confirmed",
                    affected_location=contract.url,
                    description=(
                        "The contract declares that authentication is required, but the "
                        "handshake returned 101 (Switching Protocols) with no credential "
                        "header. Confirm whether message-level auth compensates."
                    ),
                    cwe_ids=["CWE-306"],
                    standard_refs=["OWASP-ASVS-5.0:4.1.1"],
                    evidence=f"HTTP/1.1 {result.status} for an unauthenticated handshake",
                )
            ]
        return []

    def _check_origin(self, contract: WebSocketContract, guard: EgressGuard) -> list[RawFinding]:
        if not contract.reject_foreign_origin:
            return []
        result, connection = handshake(contract, guard, origin=_FOREIGN_ORIGIN)
        if connection is not None:
            connection.close()
        if result.status == 101:
            return [
                RawFinding(
                    title="WebSocket handshake accepts an arbitrary Origin",
                    category="authentication",
                    severity="medium",
                    confidence="confirmed",
                    affected_location=contract.url,
                    description=(
                        f"A handshake carrying Origin {_FOREIGN_ORIGIN} was accepted. "
                        "Without Origin validation a third-party page can open an "
                        "authenticated socket with the victim's cookies."
                    ),
                    cwe_ids=["CWE-346"],
                    standard_refs=["OWASP-ASVS-5.0:14.5.3"],
                    evidence=f"HTTP/1.1 {result.status} for a foreign Origin",
                )
            ]
        return []

    def _check_oversize(self, contract: WebSocketContract, guard: EgressGuard) -> list[RawFinding]:
        limit = contract.max_message_bytes
        result, connection = handshake(contract, guard)
        if connection is None:
            return []
        try:
            oversized = "A" * (limit + 1024)
            connection.send_text(oversized)
            try:
                opcode, payload = connection.receive(timeout=3.0)
            except (WebSocketError, OSError):
                return []  # connection dropped: the limit is enforced
            if opcode in {0x8, 0x9, 0xA}:
                return []
            accepted = len(payload) >= limit
        except (WebSocketError, OSError):
            return []
        finally:
            connection.close()
        if accepted:
            return [
                RawFinding(
                    title="WebSocket accepts frames larger than the documented limit",
                    category="resource_limits",
                    severity="medium",
                    confidence="medium",
                    affected_location=contract.url,
                    description=(
                        f"A {limit + 1024} byte message was accepted although the contract "
                        f"documents a {limit} byte limit."
                    ),
                    cwe_ids=["CWE-770"],
                    standard_refs=["OWASP-ASVS-5.0:12.3.4"],
                    evidence=f"sent {limit + 1024} bytes; peer replied with {len(payload)} bytes",
                )
            ]
        return []

    def _check_steps(self, contract: WebSocketContract, guard: EgressGuard) -> list[RawFinding]:
        findings: list[RawFinding] = []
        plan_by_name = {item["check"]: item for item in test_plan(contract)}
        for step in contract.steps:
            result, connection = handshake(contract, guard)
            if connection is None:
                findings.append(
                    RawFinding(
                        title=f"Documented WebSocket step '{step.name}' could not be exercised",
                        category="coverage_gap",
                        severity="info",
                        confidence="high",
                        affected_location=contract.url,
                        description=(
                            f"The handshake returned HTTP {result.status}, so the documented "
                            "exchange was not tested."
                        ),
                        standard_refs=["OWASP-ASVS-5.0:4.2.1"],
                        evidence=f"HTTP/1.1 {result.status}",
                    )
                )
                continue
            try:
                findings.extend(self._run_step(contract, step, connection, plan_by_name, result))
            finally:
                connection.close()
        return findings

    def _run_step(
        self,
        contract: WebSocketContract,
        step: MessageStep,
        connection: Any,
        plan_by_name: dict[str, dict[str, Any]],
        handshake_result: Any,
    ) -> list[RawFinding]:
        standards = plan_by_name.get(f"ws.step.{step.name}", {}).get(
            "standards", ["OWASP-ASVS-5.0:4.2.1"]
        )
        try:
            connection.send_text(step.send)
            opcode, payload = connection.receive(timeout=5.0)
        except (WebSocketError, OSError) as exc:
            return [
                RawFinding(
                    title=f"Documented WebSocket step '{step.name}' got no usable response",
                    category="coverage_gap",
                    severity="low",
                    confidence="medium",
                    affected_location=contract.url,
                    description=(
                        "The documented message produced no data frame. Coverage is "
                        f"incomplete: {exc}"
                    ),
                    standard_refs=standards,
                    evidence=f"sent: {step.send[:200]}",
                )
            ]

        if opcode == 0x8:
            return []
        text = payload.decode("utf-8", errors="replace")

        if step.expect_denied:
            if text.strip():
                return [
                    RawFinding(
                        title=(
                            f"WebSocket step '{step.name}' returned data "
                            "where denial was documented"
                        ),
                        category="authorization",
                        severity="high",
                        confidence="high",
                        affected_location=contract.url,
                        description=(
                            "The contract documents that this message must be refused, but "
                            "the server answered with a payload. This is object-level "
                            "authorization evidence, not a guess."
                        ),
                        cwe_ids=["CWE-639", "CWE-285"],
                        standard_refs=standards,
                        evidence=f"sent: {step.send[:200]}\nreceived: {text[:600]}",
                    )
                ]
            return []

        if step.expect_contains and step.expect_contains not in text:
            return [
                RawFinding(
                    title=f"WebSocket step '{step.name}' response did not match the contract",
                    category="message_schema",
                    severity="low",
                    confidence="high",
                    affected_location=contract.url,
                    description=(f"Expected the response to contain {step.expect_contains!r}."),
                    standard_refs=standards,
                    evidence=f"sent: {step.send[:200]}\nreceived: {text[:600]}",
                )
            ]
        return []
