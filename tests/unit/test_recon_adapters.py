"""Recon adapters: subfinder, httpx, naabu, katana (scope, argv, parsers)."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.httpx_scan import HttpxAdapter, parse_httpx_jsonl
from sentriqon_api.scanning.adapters.katana_scan import KatanaAdapter, parse_katana_jsonl
from sentriqon_api.scanning.adapters.naabu_scan import NaabuAdapter, parse_naabu_jsonl
from sentriqon_api.scanning.adapters.subfinder import SubfinderAdapter, parse_subfinder_jsonl
from sentriqon_api.scanning.contracts import AdapterUnavailable, JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.sandbox import SandboxResult

_ADAPTERS = {
    adapter.plugin_id: adapter
    for adapter in (
        SubfinderAdapter(),
        HttpxAdapter(),
        NaabuAdapter(),
        KatanaAdapter(),
    )
}

_REPORTS = {
    "subfinder": '{"host":"app.example.test","source":"crtsh"}\n',
    "httpx": '{"url":"https://app.example.test/","status_code":200}\n',
    "naabu": '{"host":"app.example.test","port":443,"protocol":"tcp"}\n',
    "katana": (
        '{"request":{"method":"GET","endpoint":"https://app.example.test/"},'
        '"response":{"status_code":200}}\n'
    ),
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
        max_requests_per_second=10,
        max_concurrency=5,
        max_duration_seconds=600,
    )
    base.update(overrides)
    return JobSpec(**base)  # type: ignore[arg-type]


def _guard(
    hosts: tuple[str, ...] = ("app.example.test",), ports: tuple[int, ...] = (443,)
) -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset(hosts),
        url_prefixes=(),
        allowed_ports=frozenset(ports),
        resolver=lambda _h: ["93.184.216.34"],
    )


def _pin_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status",
        lambda pid: (f"/usr/bin/{pid}", _ADAPTERS[pid].version),
    )


# --- argv and scope -------------------------------------------------------- #


def test_subfinder_argv_is_scoped_and_proxied(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = SubfinderAdapter().build_argv(
        _job(), _guard(), "/tmp/sf.jsonl", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[0] == "/usr/bin/subfinder"
    assert argv[argv.index("-d") + 1] == "app.example.test"
    assert argv[argv.index("-proxy") + 1] == "http://127.0.0.1:43210"
    assert argv[argv.index("-o") + 1] == "/tmp/sf.jsonl"


def test_httpx_argv_honours_rate_and_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = HttpxAdapter().build_argv(
        _job(), _guard(), "/tmp/h.jsonl", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[0] == "/usr/bin/httpx"
    assert argv[argv.index("-rate-limit") + 1] == "10"
    assert argv[argv.index("-threads") + 1] == "5"
    assert argv[argv.index("-u") + 1] == "https://app.example.test/"
    assert argv[argv.index("-proxy") + 1] == "http://127.0.0.1:43210"


def test_naabu_argv_uses_connect_scan_and_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = NaabuAdapter().build_argv(
        _job(ports=(443, 22)),
        _guard(ports=(443, 22)),
        "/tmp/n.jsonl",
        proxy_url="127.0.0.1:43210",
    )
    assert argv[0] == "/usr/bin/naabu"
    assert argv[argv.index("-scan-type") + 1] == "connect"
    assert argv[argv.index("-p") + 1] == "443,22"
    assert "-host" not in argv
    assert argv[argv.index("-proxy") + 1] == "127.0.0.1:43210"


def test_katana_argv_has_fixed_shallow_depth(monkeypatch: pytest.MonkeyPatch) -> None:
    _pin_tools(monkeypatch)
    argv = KatanaAdapter().build_argv(
        _job(), _guard(), "/tmp/k.jsonl", proxy_url="http://127.0.0.1:43210"
    )
    assert argv[0] == "/usr/bin/katana"
    assert argv[argv.index("-d") + 1] == "2"
    assert "-dr" in argv
    assert argv[argv.index("-u") + 1] == "https://app.example.test/"
    assert argv[argv.index("-proxy") + 1] == "http://127.0.0.1:43210"


def test_recon_adapters_refuse_out_of_scope_before_any_run() -> None:
    guard = _guard()
    bad = _job(
        hosts=("other.example.test",),
        url_prefixes=("https://other.example.test/",),
    )
    for adapter in _ADAPTERS.values():
        with pytest.raises(EgressDenied):
            adapter.execute(bad, guard)


def test_naabu_rejects_broad_cidr_before_any_run() -> None:
    with pytest.raises(ValueError, match="whole address space|cap"):
        NaabuAdapter().build_argv(_job(hosts=("0.0.0.0/0",)), _guard(), "/tmp/n.jsonl")


@pytest.mark.parametrize("plugin_id", sorted(_ADAPTERS))
def test_recon_adapters_refuse_missing_binary(
    monkeypatch: pytest.MonkeyPatch, plugin_id: str
) -> None:
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters._recon.toolchain_status", lambda _p: (None, None)
    )
    with pytest.raises(AdapterUnavailable):
        _ADAPTERS[plugin_id].build_argv(_job(), _guard(), "/tmp/recon.out")


# --- parsers --------------------------------------------------------------- #


def test_subfinder_parser_drops_out_of_scope_hosts() -> None:
    text = "\n".join(
        [
            '{"host":"app.example.test","source":"crtsh"}',
            '{"host":"evil.other.test","source":"crtsh"}',
            "not json",
            '{"host":"app.example.test","source":"crtsh"}',
        ]
    )
    findings = parse_subfinder_jsonl(text, _guard())
    assert len(findings) == 1
    assert findings[0].category == "recon_subdomain"
    assert findings[0].affected_location == "https://app.example.test/"


def test_httpx_parser_keeps_only_in_scope_urls() -> None:
    text = (
        '{"url":"https://app.example.test/","status_code":200,"title":"Home",'
        '"tech":["nginx","React"],"webserver":"nginx"}\n'
        '{"url":"https://other.example.test/x","status_code":200}\n'
        "not json\n"
    )
    findings = parse_httpx_jsonl(text, _guard())
    assert len(findings) == 1
    assert findings[0].category == "recon_live_host"
    assert findings[0].affected_location == "https://app.example.test/"
    assert "nginx" in findings[0].evidence


def test_naabu_parser_reports_only_in_scope_open_ports() -> None:
    text = (
        '{"host":"app.example.test","port":443,"protocol":"tcp"}\n'
        '{"host":"app.example.test","port":2375,"protocol":"tcp"}\n'
        '{"host":"other.example.test","port":443,"protocol":"tcp"}\n'
    )
    findings = parse_naabu_jsonl(text, _guard())
    assert len(findings) == 1
    assert findings[0].category == "network_open_port"
    assert findings[0].affected_location == "network:app.example.test:443"


def test_naabu_parser_marks_risky_ports_critical() -> None:
    text = '{"host":"app.example.test","port":2375,"protocol":"tcp"}\n'
    findings = parse_naabu_jsonl(text, _guard(ports=(2375,)))
    assert findings[0].severity == "critical"


def test_naabu_parser_accepts_ip_only_real_output() -> None:
    # naabu 2.3.1 writes no "host" key when the input target is an IP address.
    text = (
        '{"ip":"93.184.216.34","timestamp":"2026-12-21T06:38:37Z",'
        '"port":443,"protocol":"tcp","tls":false}\n'
    )
    findings = parse_naabu_jsonl(text, _guard(hosts=("93.184.216.34",)))
    assert len(findings) == 1
    assert findings[0].affected_location == "network:93.184.216.34:443"


def test_katana_parser_drops_out_of_scope_endpoints() -> None:
    text = "\n".join(
        [
            '{"request":{"method":"GET","endpoint":"https://app.example.test/admin"},'
            '"response":{"status_code":200,"technologies":["nginx"]}}',
            '{"request":{"method":"GET","endpoint":"https://other.example.test/x"},'
            '"response":{"status_code":200}}',
            "not json",
        ]
    )
    findings = parse_katana_jsonl(text, _guard())
    assert len(findings) == 1
    assert findings[0].category == "recon_endpoint"
    assert findings[0].affected_location == "https://app.example.test/admin"


# --- run path through sandbox + proxy -------------------------------------- #


def test_recon_adapters_run_through_sandbox_with_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        seen.append((list(argv), kwargs))
        out = argv[argv.index("-o") + 1]
        Path(out).write_text(_REPORTS[Path(argv[0]).name], encoding="utf-8")
        return SandboxResult(0, "", "", True)

    _pin_tools(monkeypatch)
    monkeypatch.setattr("sentriqon_api.scanning.adapters._recon.run_sandboxed", fake_run)
    for adapter in _ADAPTERS.values():
        findings = adapter.execute(_job(), _guard())
        assert isinstance(findings, list)

    assert len(seen) == 3
    for argv, kwargs in seen:
        assert kwargs.get("allow_network") is True
        proxy = argv[argv.index("-proxy") + 1]
        if Path(argv[0]).name == "naabu":
            # naabu takes a SOCKS5 host:port and hostnames on stdin.
            assert proxy.startswith("127.0.0.1:")
            assert kwargs.get("stdin_text") == "app.example.test\n"
        else:
            assert proxy.startswith("http://127.0.0.1:")


def test_recon_adapters_report_unavailable_without_binary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("SENTRIQON_TOOLS_DIR", str(tmp_path / "no-tools"))
    for adapter in _ADAPTERS.values():
        health = adapter.health()
        assert health.available is False
        assert health.detail


def test_httpx_parser_keeps_finding_and_records_out_of_scope_redirect_target() -> None:
    text = (
        '{"url":"https://app.example.test/","status_code":302,'
        '"location":"https://other.example.test/"}\n'
        '{"url":"https://app.example.test/docs","status_code":302,'
        '"location":"/docs/"}\n'
        '{"url":"https://app.example.test/guess","status_code":302,'
        '"redirect":"https://other.example.test/guess/"}\n'
    )
    findings = parse_httpx_jsonl(text, _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/",
        "https://app.example.test/docs",
        "https://app.example.test/guess",
    ]
    assert findings[0].raw["out_of_scope_redirect"] == "https://other.example.test/"
    assert "https://other.example.test/" in findings[0].evidence
    # An in-scope relative redirect target is not recorded as out of scope.
    assert "out_of_scope_redirect" not in findings[1].raw
    # An undocumented redirect field name is ignored.
    assert "out_of_scope_redirect" not in findings[2].raw


def test_katana_parser_keeps_finding_and_records_out_of_scope_redirect_target() -> None:
    text = (
        '{"request":{"method":"GET","endpoint":"https://app.example.test/admin"},'
        '"response":{"status_code":302,"headers":'
        '{"location":"https://other.example.test/x"}}}\n'
        '{"request":{"method":"GET","endpoint":"https://app.example.test/docs"},'
        '"response":{"status_code":302,"headers":{"location":"/docs/"}}}\n'
        '{"request":{"method":"GET","endpoint":"https://app.example.test/dup"},'
        '"response":{"status_code":302,"headers":{"Location":"https://other.example.test/dup"}}}\n'
        '{"request":{"method":"GET","endpoint":"https://app.example.test/dup"},'
        '"response":{"status_code":302,"headers":{"Location":"https://other.example.test/dup"}}}\n'
    )
    findings = parse_katana_jsonl(text, _guard())
    assert [f.affected_location for f in findings] == [
        "https://app.example.test/admin",
        "https://app.example.test/docs",
        "https://app.example.test/dup",
    ]
    assert findings[0].raw["out_of_scope_redirect"] == "https://other.example.test/x"
    assert "https://other.example.test/x" in findings[0].evidence
    # An in-scope relative redirect target is not recorded as out of scope.
    assert "out_of_scope_redirect" not in findings[1].raw
    # Header names are case-insensitive, and duplicate endpoints are reported once.
    assert findings[2].raw["out_of_scope_redirect"] == "https://other.example.test/dup"
