"""API inventory from customer-supplied contracts (spec §5.2, §12.1).

Everything here is pure: it parses a documented contract (OpenAPI/Swagger JSON
or YAML, GraphQL SDL, protobuf ``.proto``) and records what the document
*says*. It never asserts that a protection is missing unless the document
itself shows it, which keeps inventory findings inside the evidence rule
(§2.3).

YAML OpenAPI is parsed with PyYAML (``safe_load``) when the text is not JSON.
YAML with unsafe tags is refused. JSON is tried first so the common path
stays dependency-light.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from sentriqon_api.scanning.contracts import RawFinding

INVENTORY_KINDS = ("openapi", "graphql", "proto")

_SECURITY_SCHEMES_QUERY = "api_key_in_query"
_MUTATION = re.compile(r"^\s*(?:type\s+)?Mutation\b", re.MULTILINE)


class InventoryDocumentError(ValueError):
    """The supplied document is not a supported or well-formed contract."""


@dataclass(frozen=True)
class InventoryOperation:
    """One addressable operation, as declared by the contract."""

    kind: str
    name: str
    auth_required: bool
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InventoryResult:
    kind: str
    operations: tuple[InventoryOperation, ...]
    findings: tuple[RawFinding, ...]
    source_name: str = ""


def detect_kind(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "openapi"
    if "openapi" in stripped[:4096] or "swagger" in stripped[:4096]:
        return "openapi"
    if re.search(r"^\s*(syntax\s*=|package\s+|service\s+|message\s+)", text, re.MULTILINE):
        return "proto"
    if re.search(r"^\s*(type\s+\w+|schema\s*\{|query\s+|extend\s+type)", text, re.MULTILINE):
        return "graphql"
    raise InventoryDocumentError("could not detect document kind; pass --kind explicitly")


def parse_document(kind: str, text: str, *, source_name: str = "") -> InventoryResult:
    if kind not in INVENTORY_KINDS:
        raise InventoryDocumentError(f"unsupported inventory kind: {kind}")
    if not text.strip():
        raise InventoryDocumentError("empty document")
    if len(text) > 2_000_000:
        raise InventoryDocumentError("document exceeds the 2 MB inventory limit")
    if kind == "openapi":
        operations, findings = _parse_openapi(text)
    elif kind == "graphql":
        operations, findings = _parse_graphql(text)
    else:
        operations, findings = _parse_proto(text)
    return InventoryResult(
        kind=kind,
        operations=tuple(operations),
        findings=tuple(findings),
        source_name=source_name,
    )


# --------------------------------------------------------------------------- #
# OpenAPI / Swagger
# --------------------------------------------------------------------------- #

_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def _load_openapi(text: str) -> dict[str, Any]:
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            raise InventoryDocumentError("OpenAPI/Swagger JSON is not valid JSON") from exc
    else:
        # YAML (common for hand-written OpenAPI). safe_load refuses unsafe
        # tags such as !!python/object by raising YAMLError.
        try:
            import yaml  # type: ignore[import-untyped]  # noqa: PLC0415 - lazy: only YAML documents need it
        except ImportError as exc:
            raise InventoryDocumentError(
                "OpenAPI/Swagger YAML needs PyYAML; install pyyaml or supply JSON"
            ) from exc
        try:
            document = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001 - any YAML error is a bad document
            raise InventoryDocumentError(f"OpenAPI/Swagger YAML is not valid: {exc}") from exc
    if not isinstance(document, dict) or not ("openapi" in document or "swagger" in document):
        raise InventoryDocumentError("document is not OpenAPI/Swagger")
    return document


def _operation_secured(operation: dict[str, Any], global_security: list[Any] | None) -> bool:
    if "security" in operation:
        return bool(operation["security"])
    return bool(global_security)


def _parse_openapi(text: str) -> tuple[list[InventoryOperation], list[RawFinding]]:
    document = _load_openapi(text)
    global_security = document.get("security")
    operations: list[InventoryOperation] = []
    findings: list[RawFinding] = []
    unauthenticated: list[str] = []
    cleartext_servers: list[str] = []
    query_api_keys: list[str] = []

    for path, item in (document.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method in _METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            name = f"{method.upper()} {path}"
            secured = _operation_secured(operation, global_security)
            operations.append(
                InventoryOperation(
                    kind="openapi",
                    name=name,
                    auth_required=secured,
                    detail={
                        "operation_id": operation.get("operationId"),
                        "tags": operation.get("tags", []),
                        "parameters": [
                            p.get("name")
                            for p in operation.get("parameters", [])
                            if isinstance(p, dict)
                        ],
                        "request_body": bool(operation.get("requestBody")),
                    },
                )
            )
            if not secured:
                unauthenticated.append(name)

    for server in document.get("servers") or []:
        url = str(server.get("url", "")) if isinstance(server, dict) else ""
        if url.startswith("http://"):
            cleartext_servers.append(url)

    components = document.get("components") or {}
    schemes = dict(components.get("securitySchemes") or {})
    schemes.update(document.get("securityDefinitions") or {})  # Swagger 2
    for scheme_name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        if scheme.get("type") == "apiKey":
            if str(scheme.get("in", "")).lower() == "query":
                query_api_keys.append(str(scheme_name))

    if unauthenticated:
        findings.append(
            RawFinding(
                title="API operations declared without an authentication requirement",
                category="api_authentication",
                severity="high",
                confidence="high",
                affected_location=f"openapi://{unauthenticated[0]}",
                description=(
                    "The contract declares no security requirement for these operations "
                    f"({len(unauthenticated)}): {', '.join(unauthenticated[:10])}. "
                    "Confirm server-side enforcement before treating this as exploitable."
                ),
                cwe_ids=["CWE-306"],
                standard_refs=["OWASP-API-2:2023", "OWASP-ASVS-5.0:4.1.1"],
                evidence="\n".join(unauthenticated[:20]),
                raw={"operations": unauthenticated[:20], "source": "openapi"},
            )
        )
    if cleartext_servers:
        findings.append(
            RawFinding(
                title="API server URL uses cleartext HTTP",
                category="transport_security",
                severity="medium",
                confidence="high",
                affected_location=f"openapi://servers/{cleartext_servers[0]}",
                description=(
                    "The declared server URL is not HTTPS, so credentials and data can "
                    "be intercepted."
                ),
                cwe_ids=["CWE-319"],
                standard_refs=["OWASP-API-8:2023", "OWASP-ASVS-5.0:12.1.1"],
                evidence="\n".join(cleartext_servers),
                raw={"servers": cleartext_servers},
            )
        )
    if query_api_keys:
        findings.append(
            RawFinding(
                title="API key authentication is passed in the query string",
                category="credential_protection",
                severity="medium",
                confidence="high",
                affected_location=f"openapi://securitySchemes/{query_api_keys[0]}",
                description=(
                    "Keys in URLs leak through access logs, proxies, browser history and "
                    "Referer headers."
                ),
                cwe_ids=["CWE-598"],
                standard_refs=["OWASP-ASVS-5.0:3.5.3"],
                evidence="\n".join(query_api_keys),
                raw={"schemes": query_api_keys},
            )
        )
    return operations, findings


# --------------------------------------------------------------------------- #
# GraphQL SDL
# --------------------------------------------------------------------------- #


def _parse_graphql(text: str) -> tuple[list[InventoryOperation], list[RawFinding]]:
    operations: list[InventoryOperation] = []
    for match in re.finditer(
        r"^\s*type\s+(Query|Mutation|Subscription)\s*\{(.*?)\}", text, re.MULTILINE | re.DOTALL
    ):
        root, body = match.group(1), match.group(2)
        for field_match in re.finditer(r"(?m)(?:^|\s)(\w+)\s*(\([^)]*\))?\s*:", body):
            name = f"{root}.{field_match.group(1)}"
            operations.append(
                InventoryOperation(
                    kind="graphql",
                    name=name,
                    auth_required=False,
                    detail={"root": root, "arguments": bool(field_match.group(2))},
                )
            )
    if not operations:
        raise InventoryDocumentError("no Query/Mutation/Subscription types found in the SDL")

    findings: list[RawFinding] = []
    mutations = [op.name for op in operations if op.name.startswith("Mutation.")]
    if mutations:
        findings.append(
            RawFinding(
                title="GraphQL mutation surface requires per-field authorization review",
                category="api_authorization",
                severity="medium",
                confidence="low",
                affected_location=f"graphql://{mutations[0]}",
                description=(
                    f"The schema declares {len(mutations)} mutations. GraphQL typically "
                    "authorises at the resolver, not the route, so object- and field-level "
                    "authorization must be tested with a documented workflow."
                ),
                cwe_ids=["CWE-639"],
                standard_refs=["OWASP-API-1:2023", "OWASP-API-5:2023"],
                evidence="\n".join(mutations[:20]),
                raw={"mutations": mutations[:20]},
            )
        )
    return operations, findings


# --------------------------------------------------------------------------- #
# protobuf
# --------------------------------------------------------------------------- #


def _parse_proto(text: str) -> tuple[list[InventoryOperation], list[RawFinding]]:
    operations: list[InventoryOperation] = []
    for service_match in re.finditer(
        r"^\s*service\s+(\w+)\s*\{(.*?)\}", text, re.MULTILINE | re.DOTALL
    ):
        service, body = service_match.group(1), service_match.group(2)
        for rpc_match in re.finditer(
            r"^\s*rpc\s+(\w+)\s*(?:\(\s*(?:stream\s+)?([\w.]+)\s*\))?\s*"
            r"returns\s*\(\s*(?:stream\s+)?([\w.]+)\s*\)",
            body,
            re.MULTILINE,
        ):
            operations.append(
                InventoryOperation(
                    kind="proto",
                    name=f"{service}/{rpc_match.group(1)}",
                    auth_required=False,
                    detail={"request": rpc_match.group(2), "response": rpc_match.group(3)},
                )
            )
    if not operations:
        raise InventoryDocumentError("no services with rpc methods found in the .proto file")

    return operations, [
        RawFinding(
            title="gRPC service surface requires metadata-level authentication review",
            category="api_authentication",
            severity="info",
            confidence="low",
            affected_location=f"proto://{operations[0].name}",
            description=(
                f"{len(operations)} RPC methods are declared. Protobuf declares no "
                "authentication, so token/metadata enforcement must be verified separately."
            ),
            standard_refs=["OWASP-API-2:2023"],
            evidence="\n".join(op.name for op in operations[:20]),
            raw={"operations": [op.name for op in operations[:20]]},
        )
    ]


# --------------------------------------------------------------------------- #
# Analysis of persisted inventory (worker side)
# --------------------------------------------------------------------------- #


def analyse_operations(operations: list[InventoryOperation], *, base_url: str) -> list[RawFinding]:
    """Re-derive inventory findings from persisted operations.

    Used by the worker adapter so a scan's findings always come from the
    inventory that was approved with the scope, not from a live re-fetch.
    """
    findings: list[RawFinding] = []
    unauth = [op.name for op in operations if not op.auth_required]
    if unauth:
        findings.append(
            RawFinding(
                title="Inventory lists operations without a declared authentication requirement",
                category="api_authentication",
                severity="high",
                confidence="medium",
                affected_location=f"{base_url}/{'/'.join(unauth[0].split(' ')[1:])}"
                if " " in unauth[0]
                else f"{base_url}/{unauth[0]}",
                description=(
                    f"{len(unauth)} operation(s) carry no security requirement in the "
                    "supplied contract. Server-side enforcement still has to be confirmed "
                    "with an authenticated test profile."
                ),
                cwe_ids=["CWE-306"],
                standard_refs=["OWASP-API-2:2023"],
                evidence="\n".join(unauth[:20]),
                raw={"operations": unauth[:20]},
            )
        )
    if not operations:
        findings.append(
            RawFinding(
                title="No API operations were supplied for this target",
                category="api_inventory",
                severity="info",
                confidence="high",
                affected_location=base_url,
                description=(
                    "Schema-based testing needs a documented contract. Without one only "
                    "coarse checks are possible, and business-level authorization cannot "
                    "be assessed."
                ),
                standard_refs=["OWASP-API-9:2023"],
                raw={"operations": []},
            )
        )
    return findings
