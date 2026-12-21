"""Regression tests for sanitized real tool output captured from the lab."""

from __future__ import annotations

from pathlib import Path

from sentriqon_api.scanning.adapters.ffuf_scan import parse_ffuf_json
from sentriqon_api.scanning.adapters.gobuster_scan import parse_gobuster_output
from sentriqon_api.scanning.adapters.httpx_scan import parse_httpx_jsonl
from sentriqon_api.scanning.adapters.katana_scan import parse_katana_jsonl
from sentriqon_api.scanning.adapters.naabu_scan import parse_naabu_jsonl
from sentriqon_api.scanning.adapters.nikto_scan import parse_nikto_json
from sentriqon_api.scanning.adapters.subfinder import parse_subfinder_jsonl
from sentriqon_api.scanning.adapters.whatweb_scan import parse_whatweb_json
from sentriqon_api.scanning.egress import EgressGuard

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures-lab"
BASE_URL = "https://app.example.test/"


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.example.test"}),
        url_prefixes=(BASE_URL,),
        allowed_ports=frozenset({443}),
        resolver=lambda _host: ["93.184.216.34"],
    )


def _read(name: str) -> str:
    path = FIXTURES / name
    assert path.is_file(), f"missing fixture: {path}"
    return path.read_text(encoding="utf-8")


def test_subfinder_real_output_is_empty_after_sanitization() -> None:
    assert parse_subfinder_jsonl(_read("subfinder.jsonl"), _guard()) == []


def test_httpx_real_output_parses_one_host() -> None:
    findings = parse_httpx_jsonl(_read("httpx.jsonl"), _guard())
    assert len(findings) == 1
    assert findings[0].category == "recon_live_host"


def test_naabu_real_output_parses_one_open_port() -> None:
    findings = parse_naabu_jsonl(_read("naabu.jsonl"), _guard())
    assert len(findings) == 1
    assert findings[0].category == "network_open_port"


def test_katana_real_output_parses_four_endpoints() -> None:
    findings = parse_katana_jsonl(_read("katana.jsonl"), _guard())
    assert len(findings) == 4
    assert all(finding.category == "recon_endpoint" for finding in findings)


def test_nikto_real_output_parses_ten_findings() -> None:
    findings = parse_nikto_json(_read("nikto.json"), BASE_URL, _guard())
    assert len(findings) == 10
    assert all(finding.category == "nikto_finding" for finding in findings)


def test_whatweb_real_output_parses_one_technology_set() -> None:
    findings = parse_whatweb_json(_read("whatweb.json"), _guard())
    assert len(findings) == 1
    assert findings[0].category == "web_technology"


def test_ffuf_real_output_parses_eight_paths() -> None:
    findings = parse_ffuf_json(_read("ffuf.json"), BASE_URL, _guard())
    assert len(findings) == 8
    assert all(finding.category == "web_discovered_path" for finding in findings)


def test_gobuster_real_output_parses_eight_paths() -> None:
    findings = parse_gobuster_output(_read("gobuster.txt"), BASE_URL, _guard())
    assert len(findings) == 8
    assert all(finding.category == "web_discovered_path" for finding in findings)
