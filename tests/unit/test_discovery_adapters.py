"""Discovery adapters: nikto, whatweb, ffuf, gobuster (scope, argv, parsers)."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters._discovery import DISCOVERY_WORDLIST
from sentriqon_api.scanning.adapters.ffuf_scan import FfufAdapter, parse_ffuf_json
from sentriqon_api.scanning.adapters.gobuster_scan import (
    GobusterAdapter,
    parse_gobuster_output,
)
from sentriqon_api.scanning.adapters.nikto_scan import NiktoAdapter, parse_nikto_json
from sentriqon_api.scanning.adapters.whatweb_scan import WhatwebAdapter, parse_whatweb_json
from sentriqon_api.scanning.contracts import AdapterUnavailable, JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.sandbox import SandboxResult

_ADAPTERS = {
    adapter.plugin_id: adapter
    for adapter in (
        NiktoAdapter(),
        WhatwebAdapter(),
        FfufAdapter(),
        GobusterAdapter(),
    )
}

_REPORTS = {
    "nikto": '{"vulnerabilities":[{"id":"1","url":"/x","msg":"Exposed"}]}',
    "whatweb": '[{"target":"https://app.example.test/","plugins":{"Nginx":{}}}]',
    "ffuf": '{"results":[{"url":"https://app.example.test/admin","status":200}]}',
    "gobuster": '{"Path":"/admin","Status":200}',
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


def _pin_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status",
        lambda pid: (f"/usr/bin/{pid}", _ADAPTERS[pid].version),
    )


# --- argv and bounds ------------------------------------------------------- #


def test_nikto_argv_is_bounded_and_proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = NiktoAdapter().build_argv(
        _job(), _guard(), "/tmp/nikto.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[argv.index("-h") + 1] == "https://app.example.test/"
    assert argv[argv.index("-Tuning") + 1] == "123"
    assert argv[argv.index("-maxtime") + 1] == "300s"
    assert argv[argv.index("-useproxy") + 1] == "http://127.0.0.1:43210"
    assert argv[argv.index("-Format") + 1] == "json"


def test_whatweb_argv_is_passive_and_proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = WhatwebAdapter().build_argv(
        _job(), _guard(), "/tmp/ww.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[argv.index("-a") + 1] == "1"
    # WhatWeb --proxy parses host:port by splitting on ':', so a URL scheme
    # would break it (host "http", port 0).
    assert argv[argv.index("--proxy") + 1] == "127.0.0.1:43210"
    assert "--follow-redirect=never" in argv
    assert argv[-1] == "https://app.example.test/"


def test_ffuf_argv_is_directory_only_with_rate_and_small_wordlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _pin_tools(monkeypatch)
    argv = FfufAdapter().build_argv(
        _job(), _guard(), "/tmp/ffuf.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[argv.index("-u") + 1] == "https://app.example.test/FUZZ"
    assert argv[argv.index("-w") + 1] == str(DISCOVERY_WORDLIST)
    assert argv[argv.index("-rate") + 1] == "4"
    assert argv[argv.index("-t") + 1] == "3"
    assert argv[argv.index("-x") + 1] == "http://127.0.0.1:43210"
    words = DISCOVERY_WORDLIST.read_text(encoding="utf-8").splitlines()
    assert 1 <= len(words) <= 100
    assert all(":" not in word for word in words)


def test_gobuster_argv_is_dir_mode_only_with_delay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _pin_tools(monkeypatch)
    argv = GobusterAdapter().build_argv(
        _job(), _guard(), "/tmp/gb.json", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[1] == "dir"
    for forbidden in ("vhost", "dns", "fuzz", "s3", "dirb"):
        assert forbidden not in argv
    assert argv[argv.index("--url") + 1] == "https://app.example.test/"
    assert argv[argv.index("--wordlist") + 1] == str(DISCOVERY_WORDLIST)
    assert argv[argv.index("--delay") + 1] == "250ms"
    assert argv[argv.index("--proxy") + 1] == "http://127.0.0.1:43210"
    # gobuster 3.6 has no --format flag; it writes text result lines.
    assert "--format" not in argv


def test_discovery_adapters_refuse_out_of_scope_before_any_run() -> None:
    guard = _guard()
    bad = _job(
        hosts=("other.example.test",),
        url_prefixes=("https://other.example.test/",),
    )
    for adapter in _ADAPTERS.values():
        with pytest.raises(EgressDenied):
            adapter.execute(bad, guard)


@pytest.mark.parametrize("plugin_id", sorted(_ADAPTERS))
def test_discovery_adapters_refuse_missing_binary(
    monkeypatch: pytest.MonkeyPatch, plugin_id: str
) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status", lambda _p: (None, None)
    )
    with pytest.raises(AdapterUnavailable):
        _ADAPTERS[plugin_id].build_argv(_job(), _guard(), "/tmp/discovery.out")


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


def test_nikto_parser_takes_path_from_msg_when_url_is_empty() -> None:
    text = (
        '{"host":"app.example.test","vulnerabilities":['
        '{"id":"006609","method":"GET","url":"",'
        '"msg":"/.git/HEAD: Git HEAD file found."},'
        '{"id":"999957","method":"GET","url":"",'
        '"msg":"/: Missing X-Frame-Options."}]}'
    )
    findings = parse_nikto_json(text, "https://app.example.test/", _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/.git/HEAD",
        "https://app.example.test/",
    ]
    assert findings[0].title == "Git HEAD file found."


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


def test_gobuster_parser_handles_text_output() -> None:
    text = (
        "admin                (Status: 301) [Size: 0] [--> https://app.example.test/admin/]\n"
        "login                (Status: 200) [Size: 2]\n"
    )
    findings = parse_gobuster_output(text, "https://app.example.test/", _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/admin",
        "https://app.example.test/login",
    ]
    assert findings[1].raw["status"] == 200
    assert findings[1].raw["size"] == 2


def test_gobuster_parser_handles_real_output_with_leading_slash_and_ansi() -> None:
    # gobuster 3.6 prints a leading slash and can prefix lines with the
    # terminal erase sequence even when --no-color is set.
    text = (
        "\r\x1b[2K/admin                (Status: 301) [Size: 0] [--> /admin/]\n"
        "\r\x1b[2K/robots.txt           (Status: 200) [Size: 14]\n"
        "Progress: 32 / 33 (96.97%)\n"
    )
    findings = parse_gobuster_output(text, "https://app.example.test/", _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/admin",
        "https://app.example.test/robots.txt",
    ]


def test_nikto_parser_accepts_null_url_from_reporter() -> None:
    text = (
        '{"host":"app.example.test","vulnerabilities":['
        '{"id":"999957","method":"GET","url":null,'
        '"msg":"/: Missing X-Frame-Options."}]}'
    )
    findings = parse_nikto_json(text, "https://app.example.test/", _guard())
    assert len(findings) == 1
    assert findings[0].affected_location == "https://app.example.test/"


# --- run path through sandbox + proxy -------------------------------------- #


def test_discovery_adapters_run_through_sandbox_with_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        seen.append((list(argv), kwargs))
        if "-output" in argv:
            out = argv[argv.index("-output") + 1]
        elif "--log-json" in argv:
            out = argv[argv.index("--log-json") + 1]
        elif "-o" in argv:
            out = argv[argv.index("-o") + 1]
        else:
            out = argv[argv.index("--output") + 1]
        Path(out).write_text(_REPORTS[Path(argv[0]).name], encoding="utf-8")
        return SandboxResult(0, "", "", True)

    _pin_tools(monkeypatch)
    monkeypatch.setattr("sentriqon_api.scanning.adapters._recon.run_sandboxed", fake_run)
    for adapter in _ADAPTERS.values():
        findings = adapter.execute(_job(), _guard())
        assert len(findings) == 1

    assert len(seen) == 4
    for argv, kwargs in seen:
        tool = Path(argv[0]).name
        assert kwargs.get("allow_network") is True
        assert kwargs.get("input_path") == (
            DISCOVERY_WORDLIST if tool in {"ffuf", "gobuster"} else None
        )
        assert kwargs.get("tool_dir") is (tool in {"nikto", "whatweb"})
        if tool == "whatweb":
            proxy = argv[argv.index("--proxy") + 1]
            assert proxy.startswith("127.0.0.1:") and "://" not in proxy, argv
        else:
            proxy_tokens = [a for a in argv if a.startswith("http://127.0.0.1:")]
            assert proxy_tokens, argv


def test_discovery_adapters_report_unavailable_without_binary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SENTRIQON_TOOLS_DIR", str(tmp_path / "no-tools"))
    for adapter in _ADAPTERS.values():
        health = adapter.health()
        assert health.available is False
        assert health.detail


def test_ffuf_parser_keeps_finding_and_records_out_of_scope_redirect_target() -> None:
    text = (
        '{"results":['
        '{"url":"https://app.example.test/admin","status":301,"length":0,'
        '"redirectlocation":"https://other.example.test/admin/"},'
        '{"url":"https://app.example.test/docs","status":301,"length":0,'
        '"redirectlocation":"/docs/"},'
        '{"url":"https://app.example.test/guess","status":301,"length":0,'
        '"redirect":"https://other.example.test/guess/"}]}'
    )
    findings = parse_ffuf_json(text, "https://app.example.test/", _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/admin",
        "https://app.example.test/docs",
        "https://app.example.test/guess",
    ]
    assert findings[0].raw["out_of_scope_redirect"] == "https://other.example.test/admin/"
    assert "https://other.example.test/admin/" in findings[0].evidence
    # An in-scope relative redirect target is not recorded as out of scope.
    assert "out_of_scope_redirect" not in findings[1].raw
    # An undocumented redirect field name is ignored.
    assert "out_of_scope_redirect" not in findings[2].raw


def test_gobuster_parser_keeps_finding_and_records_out_of_scope_redirect_target() -> None:
    text = (
        "admin (Status: 301) [Size: 0] [--> https://other.example.test/admin/]\n"
        "login (Status: 301) [Size: 0] [--> //other.example.test/login/]\n"
        "docs (Status: 301) [Size: 0] [--> /docs/]\n"
    )
    findings = parse_gobuster_output(text, "https://app.example.test/", _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/admin",
        "https://app.example.test/login",
        "https://app.example.test/docs",
    ]
    assert findings[0].raw["out_of_scope_redirect"] == "https://other.example.test/admin/"
    assert "https://other.example.test/admin/" in findings[0].evidence
    # Protocol-relative targets resolve against the finding URL before the check.
    assert findings[1].raw["out_of_scope_redirect"] == "https://other.example.test/login/"
    # An in-scope relative target is not recorded as an out-of-scope redirect.
    assert "out_of_scope_redirect" not in findings[2].raw


def test_whatweb_parser_ignores_undocumented_redirect_field() -> None:
    text = (
        '[{"target":"https://app.example.test/","redirect":"https://other.example.test/",'
        '"plugins":{"Nginx":{"version":["1.24"]}}}]'
    )
    findings = parse_whatweb_json(text, _guard())
    assert len(findings) == 1
    assert "out_of_scope_redirect" not in findings[0].raw


def test_nikto_parser_ignores_undocumented_redirect_field() -> None:
    text = (
        '{"vulnerabilities":[{"id":"1","method":"GET","url":"/admin/",'
        '"msg":"Admin panel exposed","redirect":"https://other.example.test/x"}]}'
    )
    findings = parse_nikto_json(text, "https://app.example.test/", _guard())
    assert len(findings) == 1
    assert "out_of_scope_redirect" not in findings[0].raw
