"""Discovery adapters: nikto, whatweb, ffuf, gobuster (scope, argv, parsers)."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.ffuf_scan import (
    DISCOVERY_WORDLIST,
    FfufAdapter,
    parse_ffuf_json,
)
from sentriqon_api.scanning.adapters.gobuster_scan import (
    GobusterAdapter,
    parse_gobuster_output,
)
from sentriqon_api.scanning.adapters.nikto_scan import NiktoAdapter, parse_nikto_json
from sentriqon_api.scanning.adapters.whatweb_scan import WhatwebAdapter, parse_whatweb_json
from sentriqon_api.scanning.contracts import AdapterUnavailable, JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard

_PINNED = {
    "nikto": "2.5.0",
    "whatweb": "0.5.5",
    "ffuf": "2.1.0",
    "gobuster": "3.6.0",
}


def _job(**overrides) -> JobSpec:  # type: ignore[no-untyped-def]
    base = dict(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="safe_active",
        environment="staging",
        hosts=("app.example.test",),
        url_prefixes=("https://app.example.test/",),
        ports=(443,),
        allowed_test_categories=(),
        max_requests_per_second=4,
        max_concurrency=3,
        max_duration_seconds=600,
    )
    base.update(overrides)
    return JobSpec(**base)  # type: ignore[arg-type]


def _guard() -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset({"app.example.test"}),
        url_prefixes=(),
        allowed_ports=frozenset({443}),
        resolver=lambda _h: ["93.184.216.34"],
    )


def _pin(monkeypatch: pytest.MonkeyPatch, module: str, adapter: object) -> None:
    plugin_id = adapter.plugin_id  # type: ignore[attr-defined]
    monkeypatch.setattr(
        f"sentriqon_api.scanning.adapters.{module}.toolchain_status",
        lambda _pid: (f"/usr/bin/{plugin_id}", _PINNED[plugin_id]),
    )


# --- argv and bounds ------------------------------------------------------- #


def test_nikto_argv_is_bounded_and_proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = NiktoAdapter()
    _pin(monkeypatch, "nikto_scan", adapter)
    argv = adapter.build_argv(
        _job(), _guard(), "/tmp/nikto.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[argv.index("-h") + 1] == "https://app.example.test/"
    assert argv[argv.index("-Tuning") + 1] == "123"
    assert argv[argv.index("-maxtime") + 1] == "300s"
    assert argv[argv.index("-useproxy") + 1] == "http://127.0.0.1:43210"
    assert argv[argv.index("-Format") + 1] == "json"


def test_whatweb_argv_is_passive_and_proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = WhatwebAdapter()
    _pin(monkeypatch, "whatweb_scan", adapter)
    argv = adapter.build_argv(_job(), _guard(), "/tmp/ww.json", proxy_url="http://127.0.0.1:43210")
    assert argv[argv.index("-a") + 1] == "1"
    assert argv[argv.index("--proxy") + 1] == "http://127.0.0.1:43210"
    assert argv[-1] == "https://app.example.test/"


def test_ffuf_argv_is_directory_only_with_rate_and_small_wordlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = FfufAdapter()
    _pin(monkeypatch, "ffuf_scan", adapter)
    argv = adapter.build_argv(
        _job(), _guard(), "/tmp/ffuf.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[argv.index("-u") + 1] == "https://app.example.test/FUZZ"
    assert argv[argv.index("-w") + 1] == str(DISCOVERY_WORDLIST)
    assert argv[argv.index("-rate") + 1] == "4"
    assert argv[argv.index("-t") + 1] == "3"
    assert argv[argv.index("-x") + 1] == "http://127.0.0.1:43210"
    words = DISCOVERY_WORDLIST.read_text(encoding="utf-8").splitlines()
    assert 1 <= len(words) <= 100
    assert all(":" not in w for w in words)


def test_gobuster_argv_is_dir_mode_only_with_delay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = GobusterAdapter()
    _pin(monkeypatch, "gobuster_scan", adapter)
    argv = adapter.build_argv(_job(), _guard(), "/tmp/gb.json", proxy_url="http://127.0.0.1:43210")
    assert argv[1] == "dir"
    for forbidden in ("vhost", "dns", "fuzz", "s3", "dirb"):
        assert forbidden not in argv
    assert argv[argv.index("--url") + 1] == "https://app.example.test/"
    assert argv[argv.index("--wordlist") + 1] == str(DISCOVERY_WORDLIST)
    assert argv[argv.index("--delay") + 1] == "250ms"
    assert argv[argv.index("--proxy") + 1] == "http://127.0.0.1:43210"


def test_discovery_adapters_refuse_out_of_scope_before_any_run() -> None:
    guard = _guard()
    bad = _job(
        hosts=("other.example.test",),
        url_prefixes=("https://other.example.test/",),
    )
    for adapter in (NiktoAdapter(), WhatwebAdapter(), FfufAdapter(), GobusterAdapter()):
        with pytest.raises(EgressDenied):
            adapter.execute(bad, guard)


def test_discovery_adapters_refuse_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.nikto_scan.toolchain_status", lambda _p: (None, None)
    )
    with pytest.raises(AdapterUnavailable):
        NiktoAdapter().build_argv(_job(), _guard(), "/tmp/n.json")


# --- parsers --------------------------------------------------------------- #


def test_nikto_parser_reports_findings_and_drops_out_of_scope() -> None:
    text = (
        '{"vulnerabilities":['
        '{"id":"999","method":"GET","url":"/admin/","msg":"Admin panel exposed"},'
        '{"id":"1","method":"GET","url":"https://other.example.test/x","msg":"Other"}]}'
    )
    findings = parse_nikto_json(text, "https://app.example.test/", _guard())
    assert len(findings) == 1
    assert findings[0].category == "nikto_finding"
    assert findings[0].affected_location == "https://app.example.test/admin/"


def test_whatweb_parser_reports_technologies() -> None:
    text = (
        '[{"target":"https://app.example.test/","plugins":'
        '{"Nginx":{"version":["1.24"]},"PHP":{"version":["8.2"]}}}]'
    )
    findings = parse_whatweb_json(text, _guard())
    assert len(findings) == 1
    assert findings[0].category == "web_technology"
    assert "Nginx 1.24" in findings[0].evidence


def test_ffuf_parser_reports_paths_and_drops_out_of_scope() -> None:
    text = (
        '{"results":['
        '{"url":"https://app.example.test/admin","status":301,"length":0},'
        '{"url":"https://other.example.test/secret","status":200,"length":5}]}'
    )
    findings = parse_ffuf_json(text, "https://app.example.test/", _guard())
    assert len(findings) == 1
    assert findings[0].category == "web_discovered_path"
    assert findings[0].affected_location == "https://app.example.test/admin"


def test_gobuster_parser_handles_jsonl_and_drops_out_of_scope() -> None:
    text = (
        '{"Path":"/admin","Status":301,"Size":0}\n'
        '{"Path":"https://other.example.test/x","Status":200,"Size":1}\n'
    )
    findings = parse_gobuster_output(text, "https://app.example.test/", _guard())
    assert len(findings) == 1
    assert findings[0].affected_location == "https://app.example.test/admin"
    assert findings[0].raw["status"] == 301


# --- run path through sandbox + proxy -------------------------------------- #


def test_discovery_adapters_run_through_sandbox_with_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sentriqon_api.scanning.sandbox import SandboxResult

    seen: list[tuple[list[str], dict]] = []
    texts = {
        "nikto.pl": '{"vulnerabilities":[{"id":"1","url":"/x","msg":"Exposed"}]}',
        "whatweb": '[{"target":"https://app.example.test/","plugins":{"Nginx":{}}}]',
        "ffuf": '{"results":[{"url":"https://app.example.test/admin","status":200}]}',
        "gobuster": '{"Path":"/admin","Status":200}',
    }

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        seen.append((list(argv), kwargs))
        tool = Path(argv[0]).name
        if tool in {"ffuf", "gobuster"}:
            out = argv[argv.index("-o" if tool == "ffuf" else "--output") + 1]
        elif "-output" in argv:
            out = argv[argv.index("-output") + 1]
            tool = "nikto.pl"
        else:
            out = argv[argv.index("--log-json") + 1]
        Path(out).write_text(texts[tool], encoding="utf-8")
        return SandboxResult(0, "", "", True)

    for module, adapter in (
        ("nikto_scan", NiktoAdapter()),
        ("whatweb_scan", WhatwebAdapter()),
        ("ffuf_scan", FfufAdapter()),
        ("gobuster_scan", GobusterAdapter()),
    ):
        _pin(monkeypatch, module, adapter)
        monkeypatch.setattr(f"sentriqon_api.scanning.adapters.{module}.run_sandboxed", fake_run)
        findings = adapter.execute(_job(), _guard())
        assert isinstance(findings, list)

    assert len(seen) == 4
    for argv, kwargs in seen:
        assert kwargs.get("allow_network") is True
        assert kwargs.get("input_path") == (
            DISCOVERY_WORDLIST if argv[0].endswith(("ffuf", "gobuster")) else None
        )
        proxy_tokens = [a for a in argv if a.startswith("http://127.0.0.1:")]
        assert proxy_tokens, argv


def test_discovery_adapters_report_unavailable_without_binary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SENTRIQON_TOOLS_DIR", str(tmp_path / "no-tools"))
    for adapter in (NiktoAdapter(), WhatwebAdapter(), FfufAdapter(), GobusterAdapter()):
        health = adapter.health()
        assert health.available is False
        assert health.detail
