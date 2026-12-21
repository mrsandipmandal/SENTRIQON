"""Adapter contract, argv building and report parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.mock_lab import MockLabAdapter
from sentriqon_api.scanning.adapters.nuclei import NucleiAdapter, parse_nuclei_jsonl
from sentriqon_api.scanning.adapters.tls import parse_testssl_report
from sentriqon_api.scanning.adapters.zap import ZapAdapter, parse_zap_report
from sentriqon_api.scanning.contracts import AdapterUnavailable, JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.registry import get_adapter, list_adapters


def job() -> JobSpec:
    return JobSpec(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="safe_active",
        environment="staging",
        hosts=("app.example.test",),
        url_prefixes=("https://app.example.test",),
        ports=(443,),
        allowed_test_categories=("web",),
        max_requests_per_second=3,
        max_concurrency=2,
        max_duration_seconds=600,
    )


def guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.example.test"}),
        url_prefixes=("https://app.example.test",),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def test_registry_lists_builtin_adapters() -> None:
    ids = {adapter.plugin_id for adapter in list_adapters()}

    assert {"zap", "nuclei", "tls", "mock-lab"} <= ids
    assert get_adapter("zap").plugin_id == "zap"


def test_registry_matches_plugin_catalog() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "plugins" / "catalog" / "catalog.json").read_text(encoding="utf-8")
    )
    entries = {item["plugin_id"]: item for item in catalog["plugins"]}
    adapters = {adapter.plugin_id: adapter for adapter in list_adapters()}

    assert len(catalog["plugins"]) == len(entries)
    assert len(adapters) == 25
    assert set(adapters) == set(entries)
    for plugin_id, adapter in adapters.items():
        item = entries[plugin_id]
        assert item["name"] == adapter.name, plugin_id
        assert item["version"] == adapter.version, plugin_id
        assert tuple(item["capabilities"]) == adapter.capabilities, plugin_id


def test_zap_argv_is_an_argument_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.zap.toolchain_status",
        lambda pid: ("/opt/zap/zap-baseline.py", "2.15.0"),
    )

    argv = ZapAdapter().build_argv(job(), "/tmp/report.json")

    assert isinstance(argv, list)
    assert argv[0] == "/opt/zap/zap-baseline.py"
    assert "-t" in argv
    assert "https://app.example.test" in argv


def test_zap_unavailable_without_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.zap.toolchain_status", lambda pid: (None, None)
    )

    # health() resolves through the catalog, not the module seam; PATH has no zap here.
    assert ZapAdapter().health().available is False
    with pytest.raises(AdapterUnavailable):
        ZapAdapter().build_argv(job(), "/tmp/r.json")


def test_nuclei_argv_honours_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.nuclei.toolchain_status",
        lambda pid: ("/usr/local/bin/nuclei", "3.3.0"),
    )

    argv = NucleiAdapter().build_argv(job(), "/tmp/n.jsonl")

    assert argv[argv.index("-rate-limit") + 1] == "3"
    assert argv[argv.index("-concurrency") + 1] == "2"
    assert "-dr" in argv


def test_tls_argv_pins_host_and_port(monkeypatch: pytest.MonkeyPatch) -> None:
    from sentriqon_api.scanning.adapters.tls import TlsAdapter

    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.tls.toolchain_status",
        lambda pid: ("/opt/testssl.sh", "3.2.3"),
    )

    argv = TlsAdapter().build_argv(job(), "/tmp/tls.json")

    assert argv[0] == "/opt/testssl.sh"
    assert "--jsonfile" in argv
    assert argv[-1] == "app.example.test:443"


def test_parse_zap_report() -> None:
    data = {
        "site": [
            {
                "name": "https://app.example.test",
                "alerts": [
                    {
                        "name": "Missing Anti-clickjacking Header",
                        "riskdesc": "Medium (Medium)",
                        "confidence": "High",
                        "url": "https://app.example.test/login",
                        "cweid": "1021",
                        "desc": "No X-Frame-Options",
                        "evidence": "GET /login",
                    }
                ],
            }
        ]
    }

    findings = parse_zap_report(data)

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].cwe_ids == ["CWE-1021"]


def test_parse_nuclei_jsonl_skips_bad_lines() -> None:
    text = (
        '{"template-id":"cve-2024-1","info":{"name":"CVE","severity":"high",'
        '"classification":{"cwe-id":["CWE-79"]}},"matched-at":"https://app.example.test/x"}\n'
        "not json\n"
    )

    findings = parse_nuclei_jsonl(text)

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].cwe_ids == ["CWE-79"]


def test_parse_testssl_skips_ok() -> None:
    # testssl --jsonfile writes a flat array (lab-verified shape).
    data = [
        {
            "id": "cert_chain",
            "severity": "OK",
            "targetHost": "app.example.test",
            "port": "443",
            "finding": "fine",
        },
        {
            "id": "cert_expiry",
            "severity": "WARN",
            "targetHost": "app.example.test",
            "port": "443",
            "finding": "expires soon",
        },
    ]

    findings = parse_testssl_report(data)

    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_mock_adapter_emits_findings_within_scope() -> None:
    findings = MockLabAdapter().execute(job(), guard())

    assert len(findings) == 2
    assert {f.severity for f in findings} == {"medium", "low"}


def test_mock_adapter_refuses_out_of_scope() -> None:
    empty = EgressGuard(allowed_hosts=frozenset(), url_prefixes=(), allowed_ports=frozenset({443}))

    with pytest.raises(EgressDenied):
        MockLabAdapter().execute(job(), empty)
