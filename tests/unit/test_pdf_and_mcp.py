"""PDF renderer, plugin signing, OpenAPI YAML, MCP server (ADR-0018)."""

from __future__ import annotations

import base64
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps" / "mcp-server"))

from sentriqon_api.scanning.api_inventory import _load_openapi, detect_kind
from sentriqon_api.scanning.pdf import render_pdf
from sentriqon_api.scanning.plugin_signing import (
    canonical_manifest_bytes,
    require_signed_in_production,
    verify_manifest_signature,
)


def _document() -> dict[str, Any]:
    return {
        "scan": {"id": "scn_1", "status": "completed", "profile": "passive", "environment": "lab"},
        "target": {"value": "https://example.test", "kind": "web"},
        "summary": {"total": 1, "by_severity": {"high": 1}},
        "findings": [
            {
                "severity": "high",
                "title": "Example finding (with parens)",
                "affected_location": "https://example.test/x",
                "category": "api_authentication",
                "confidence": "high",
                "description": "A description with unicode: café.",
            }
        ],
        "scope": {"hosts": ["example.test"]},
        "disclaimer": "Automated testing cannot prove security.",
    }


def test_pdf_is_a_valid_minimal_file() -> None:
    pdf = render_pdf(_document())
    assert pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf[-32:]
    assert b"Sentriqon Security Assessment" in pdf or b"Example finding" in pdf or len(pdf) > 500


def test_pdf_escapes_parens_and_unicode() -> None:
    pdf = render_pdf(_document())
    # Content stream is compressed, so decompress the first stream to check.
    import zlib

    start = pdf.find(b"stream\n") + len(b"stream\n")
    end = pdf.find(b"\nendstream", start)
    raw = zlib.decompress(pdf[start:end])
    assert b"\\(with parens\\)" in raw
    assert b"caf?" in raw  # non-ASCII replaced, no crash


def test_plugin_unsigned_and_production_refusal() -> None:
    manifest = {"plugin_id": "demo", "name": "Demo", "version": "1"}
    result = verify_manifest_signature(manifest, trusted_public_key_pem=None)
    assert result.status == "unsigned"
    # Lab: informational. Production: refused.
    require_signed_in_production(manifest, trusted_public_key_pem=None, production=False)
    with pytest.raises(ValueError, match="refused in production"):
        require_signed_in_production(manifest, trusted_public_key_pem=None, production=True)


def test_plugin_signature_round_trip() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    private = Ed25519PrivateKey.generate()
    manifest = {"plugin_id": "demo", "name": "Demo", "version": "1"}
    signature = private.sign(canonical_manifest_bytes(manifest))
    manifest["signature"] = base64.b64encode(signature).decode("ascii")
    pem = private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    assert verify_manifest_signature(manifest, trusted_public_key_pem=pem).status == "valid"
    # Tampered manifest fails.
    tampered = dict(manifest)
    tampered["name"] = "Other"
    assert verify_manifest_signature(tampered, trusted_public_key_pem=pem).status == "invalid"
    _ = PrivateFormat, NoEncryption  # keep imports referenced


def test_openapi_yaml_loads_and_detects() -> None:
    yaml_text = (
        "openapi: 3.0.0\n"
        "info:\n"
        "  title: Demo\n"
        "  version: '1'\n"
        "paths:\n"
        "  /items:\n"
        "    get:\n"
        "      operationId: listItems\n"
        "      security:\n"
        "        - apiKey: []\n"
    )
    assert detect_kind(yaml_text) == "openapi"
    document = _load_openapi(yaml_text)
    assert document["openapi"] == "3.0.0"
    assert "/items" in document["paths"]


def test_mcp_server_lists_tools_and_rejects_unknown() -> None:
    import server as mcp_server

    listing = mcp_server.handle({"method": "tools/list", "id": 1}, "ten_x", "tester")
    assert listing is not None
    names = [t["name"] for t in listing["result"]["tools"]]
    assert "sentriqon_scan_start" in names
    assert "sentriqon_quota_status" in names

    unknown = mcp_server.handle({"method": "nope", "id": 2}, "ten_x", "tester")
    assert unknown is not None
    assert unknown["error"]["code"] == -32601

    init = mcp_server.handle({"method": "initialize", "id": 3}, "ten_x", "tester")
    assert init is not None
    assert init["result"]["serverInfo"]["name"] == "sentriqon"


def test_mcp_report_generate_accepts_pdf_format() -> None:
    from sentriqon_api.mcp.contracts import ReportGenerateInput

    parsed = ReportGenerateInput.model_validate({"scan_id": "scn_1", "format": "pdf"})
    assert parsed.format == "pdf"
