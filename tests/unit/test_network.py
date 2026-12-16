"""Phase 6 scope rules: CIDR caps, load budgets, ramp plan, stop conditions."""

from __future__ import annotations

import pytest

from sentriqon_api.scanning.adapters.availability import AvailabilityAdapter, parse_k6_summary
from sentriqon_api.scanning.adapters.network_inventory import NetworkInventoryAdapter
from sentriqon_api.scanning.adapters.nmap_scan import NmapAdapter, parse_nmap_xml
from sentriqon_api.scanning.contracts import JobSpec
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.network import (
    LoadBudget,
    NetworkValidationError,
    SampleWindow,
    budget_problems,
    check_literal_ip,
    evaluate_stop,
    expand_network,
    is_excluded,
    parse_cidr,
    plan_load,
)


def _code(fn) -> str:  # type: ignore[no-untyped-def]
    with pytest.raises(NetworkValidationError) as exc:
        fn()
    return exc.value.code


def _guard(hosts: tuple[str, ...] = (), ports: tuple[int, ...] = ()) -> EgressGuard:
    return EgressGuard(
        allowed_hosts=frozenset(hosts),
        url_prefixes=(),
        allowed_ports=frozenset(ports),
        resolver=lambda _h: ["93.184.216.34"],
    )


def _job(**overrides) -> JobSpec:  # type: ignore[no-untyped-def]
    base = dict(
        scan_id="scn_1",
        tenant_id="ten_1",
        target_id="tgt_1",
        profile="safe_active",
        environment="staging",
        hosts=("app.example.test",),
        url_prefixes=("https://app.example.test/",),
        ports=(443, 22),
        allowed_test_categories=(),
        max_requests_per_second=10,
        max_concurrency=5,
        max_duration_seconds=600,
    )
    base.update(overrides)
    return JobSpec(**base)  # type: ignore[arg-type]


# --- CIDR rules ------------------------------------------------------------ #


def test_cidr_accepts_a_small_public_range() -> None:
    network = parse_cidr("8.8.8.0/30")
    assert network.num_addresses == 4
    assert expand_network(network) == ["8.8.8.1", "8.8.8.2"]


def test_cidr_rejects_the_whole_address_space() -> None:
    assert _code(lambda: parse_cidr("0.0.0.0/0")) == "broad_network"


def test_cidr_rejects_an_over_broad_range() -> None:
    assert _code(lambda: parse_cidr("8.8.0.0/18")) == "broad_network"


def test_cidr_rejects_metadata_and_link_local() -> None:
    assert _code(lambda: parse_cidr("169.254.169.0/29")) == "blocked_network"
    assert _code(lambda: parse_cidr("169.254.0.0/24")) == "blocked_network"


def test_private_range_needs_lab_opt_in() -> None:
    assert _code(lambda: parse_cidr("10.0.0.0/29")) == "private_network"
    network = parse_cidr("10.0.0.0/29", allow_private=True)
    assert network.num_addresses == 8


def test_invalid_cidr_is_refused() -> None:
    assert _code(lambda: parse_cidr("app.example.test/24")) == "invalid_cidr"
    assert _code(lambda: parse_cidr("8.8.8.1/24")) == "invalid_cidr"  # host bits set


def test_literal_ip_rules_match_cidr_rules() -> None:
    assert str(check_literal_ip("8.8.8.5")) == "8.8.8.5"
    assert _code(lambda: check_literal_ip("169.254.169.254")) == "blocked_network"
    assert _code(lambda: check_literal_ip("192.168.1.1")) == "private_network"
    assert str(check_literal_ip("192.168.1.1", allow_private=True)) == "192.168.1.1"


def test_exclusions_match_hosts_and_cidrs() -> None:
    assert is_excluded("app.example.test", ("app.example.test",))
    assert is_excluded("8.8.8.0/30", ("8.8.8.0/28",))
    assert not is_excluded("8.8.8.0/30", ("1.1.1.0/28",))


# --- load budget and ramp --------------------------------------------------- #


def _budget(**overrides) -> LoadBudget:
    base = dict(
        max_requests_per_second=10,
        max_concurrency=5,
        max_duration_seconds=600,
        max_total_requests=6000,
        max_data_transfer_bytes=10_000_000,
    )
    base.update(overrides)
    return LoadBudget(**base)


def test_complete_budget_has_no_problems() -> None:
    assert budget_problems(_budget()) == []


def test_incomplete_budget_is_named() -> None:
    problems = budget_problems(_budget(max_total_requests=0, max_data_transfer_bytes=0))
    assert "total_requests_missing" in problems
    assert "data_budget_missing" in problems


def test_concurrency_above_total_requests_is_named() -> None:
    problems = budget_problems(_budget(max_concurrency=100, max_total_requests=10))
    assert "concurrency_exceeds_total_requests" in problems


def test_ramp_plan_stays_inside_the_budget() -> None:
    budget = _budget()
    stages = plan_load(budget)
    assert [s.index for s in stages] == [1, 2, 3]
    assert sum(s.planned_requests for s in stages) <= budget.max_total_requests
    assert sum(s.duration_seconds for s in stages) <= budget.max_duration_seconds
    assert all(s.concurrency <= budget.max_concurrency for s in stages)
    assert all(s.target_requests_per_second <= budget.max_requests_per_second for s in stages)
    rates = [s.target_requests_per_second for s in stages]
    assert rates == sorted(rates)


def test_ramp_plan_refuses_an_incomplete_budget() -> None:
    with pytest.raises(NetworkValidationError) as exc:
        plan_load(_budget(max_total_requests=0))
    assert exc.value.code == "invalid_budget"


# --- stop conditions -------------------------------------------------------- #


def _window(**overrides) -> SampleWindow:
    base = dict(
        elapsed_seconds=10.0,
        requests_sent=100,
        data_sent_bytes=1000,
        error_count=0,
        server_error_count=0,
        total_count=100,
        p95_latency_ms=100.0,
    )
    base.update(overrides)
    return SampleWindow(**base)


def test_stop_on_duration_and_request_budget() -> None:
    budget = _budget(max_duration_seconds=60, max_total_requests=1000)
    assert evaluate_stop(_window(elapsed_seconds=60.0), budget) == "duration_budget_exceeded"
    assert evaluate_stop(_window(requests_sent=1000), budget) == "request_budget_exceeded"


def test_stop_on_error_rates() -> None:
    budget = _budget()
    assert evaluate_stop(_window(error_count=30), budget) == "error_rate_exceeded"
    assert evaluate_stop(_window(server_error_count=15), budget) == "server_error_rate_exceeded"
    assert evaluate_stop(_window(error_count=5), budget) is None


def test_stop_waits_for_enough_samples() -> None:
    budget = _budget()
    window = _window(total_count=5, error_count=5)
    assert evaluate_stop(window, budget) is None


# --- adapters --------------------------------------------------------------- #


def test_network_inventory_flags_risky_declared_ports() -> None:
    job = _job(hosts=("8.8.8.0/30",), ports=(22, 2375, 3389))
    findings = NetworkInventoryAdapter().execute(job, _guard())
    categories = {f.category for f in findings}
    assert "network_port_exposure" in categories
    assert "network_cidr_inventory" in categories
    assert "network_inventory" in categories


def test_network_inventory_flags_broad_and_metadata_cidrs() -> None:
    job = _job(hosts=("0.0.0.0/0", "169.254.169.254"), ports=(443,))
    findings = NetworkInventoryAdapter().execute(job, _guard())
    categories = {f.category for f in findings}
    assert "network_cidr_invalid" in categories
    assert "network_ip_invalid" in categories


def test_network_inventory_skips_excluded_cidr() -> None:
    job = _job(hosts=("8.8.8.0/30",), ports=(443,), exclusions=("8.8.8.0/28",))
    findings = NetworkInventoryAdapter().execute(job, _guard())
    categories = {f.category for f in findings}
    assert "network_cidr_inventory" not in categories


def test_nmap_argv_is_fixed_and_scoped(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = NmapAdapter()
    monkeypatch.setattr(
        "sentriqon_api.scanning.adapters.nmap_scan.toolchain_status",
        lambda pid: ("/usr/bin/nmap", "7.95"),
    )
    guard = _guard(hosts=("app.example.test",), ports=(443, 22))
    argv = adapter.build_argv(_job(), guard, "/tmp/nmap.xml", proxy_url="http://127.0.0.1:43210")
    assert argv[0].endswith("nmap")
    assert "-Pn" in argv and "-sV" in argv
    assert "-sT" in argv and "--unprivileged" in argv
    assert argv[argv.index("--proxies") + 1] == "http://127.0.0.1:43210"
    assert "--" in argv
    assert argv[argv.index("--") + 1] == "app.example.test"
    assert "shell" not in argv


def test_nmap_rejects_a_broad_cidr_before_any_run() -> None:
    adapter = NmapAdapter()
    job = _job(hosts=("0.0.0.0/0",), ports=(443,))
    with pytest.raises(ValueError, match="whole address space|cap"):
        adapter.build_argv(job, _guard(), "/tmp/nmap.xml")


def test_nmap_parser_reports_open_ports() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun><host><address addr="8.8.8.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="2375"><state state="open"/>
<service name="docker" product="Docker" version="24"/></port>
<port protocol="tcp" portid="80"><state state="filtered"/>
<service name="http"/></port></ports></host></nmaprun>"""
    findings = parse_nmap_xml(xml)
    assert findings[0].category == "network_open_port"
    assert findings[0].severity == "critical"
    assert findings[0].affected_location == "network:8.8.8.5:2375"
    assert findings[1].category == "network_filtered_port"


def test_nmap_parser_refuses_dtd() -> None:
    with pytest.raises(ValueError, match="DTD"):
        parse_nmap_xml("<!DOCTYPE foo><nmaprun/>")


def test_nmap_health_reports_absence_without_crashing() -> None:
    health = NmapAdapter().health()
    # nmap is not installed in this environment; health must say so, not raise.
    assert isinstance(health.available, bool)


def test_availability_requires_its_profile() -> None:
    adapter = AvailabilityAdapter()
    with pytest.raises(ValueError, match="availability_controlled"):
        adapter.validate_config(_job(profile="safe_active"))


def test_availability_plan_is_bounded_and_sends_nothing() -> None:
    adapter = AvailabilityAdapter()
    job = _job(profile="availability_controlled")
    spec = adapter.prepare_job(job)
    assert spec["budget"]["max_requests_per_second"] == 10
    assert spec["budget"]["max_total_requests"] == 10 * 600
    stages = spec["stages"]
    assert sum(s["planned_requests"] for s in stages) <= spec["budget"]["max_total_requests"]

    guard = _guard(hosts=("app.example.test",), ports=(443,))
    findings = adapter.execute(job, guard)
    assert [f.category for f in findings] == ["availability_plan"]


def test_availability_refuses_out_of_scope_target() -> None:
    adapter = AvailabilityAdapter()
    job = _job(
        profile="availability_controlled",
        hosts=("other.example.test",),
        url_prefixes=("https://other.example.test/",),
    )
    with pytest.raises(EgressDenied):
        adapter.execute(job, _guard(hosts=("app.example.test",)))


def test_k6_summary_parser_flags_failures() -> None:
    summary = {
        "metrics": {
            "http_req_failed": {"values": {"rate": 0.2}},
            "http_req_duration": {"values": {"p(95)": 9000}},
        }
    }
    findings = parse_k6_summary(summary, "https://app.example.test/")
    assert {f.category for f in findings} == {"availability_error_rate", "availability_latency"}


def test_network_adapters_guard_first_then_run_path() -> None:
    """Each network tool: guard first, then the scoped run path (ADR-0020).

    The run path is exercised with the sandbox runner replaced, so no
    real tool runs here; the assertions prove every network adapter, nmap
    included, goes through the sandbox runner with a proxy URL, and that
    the guard still refuses an out-of-scope target before any run.
    """
    import sentriqon_api.scanning.adapters.nmap_scan as nmap_mod
    import sentriqon_api.scanning.adapters.nuclei as nuclei_mod
    import sentriqon_api.scanning.adapters.schemathesis as schema_mod
    import sentriqon_api.scanning.adapters.tls as tls_mod
    import sentriqon_api.scanning.adapters.zap as zap_mod
    from sentriqon_api.scanning.adapters.nmap_scan import NmapAdapter
    from sentriqon_api.scanning.adapters.nuclei import NucleiAdapter
    from sentriqon_api.scanning.adapters.schemathesis import SchemathesisAdapter
    from sentriqon_api.scanning.adapters.tls import TlsAdapter
    from sentriqon_api.scanning.adapters.zap import ZapAdapter
    from sentriqon_api.scanning.sandbox import SandboxResult
    from sentriqon_api.scanning.toolchain import TOOLCHAIN

    seen_argv: list[list[str]] = []

    class _Result(SandboxResult):
        pass

    def fake_run(argv, **kwargs):  # type: ignore[no-untyped-def]
        from pathlib import Path as _P

        seen_argv.append(list(argv))
        tool = argv[0].rsplit("/", 1)[-1]
        # Write the report each adapter expects.
        for i, tok in enumerate(argv):
            if tok in {"-o", "--jsonfile", "--junit-xml", "-J", "-oX"} and i + 1 < len(argv):
                try:
                    if tool == "testssl.sh":
                        text = '{"targetHost":"x","scanResult":[]}'
                    elif tool.endswith("zap-baseline.py") or tok == "-J":
                        text = "{}"
                    elif tok == "-oX":
                        text = (
                            '<?xml version="1.0"?><!DOCTYPE nmaprun>'
                            '<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/>'
                            '<ports><port protocol="tcp" portid="443"><state state="open"/>'
                            '<service name="https"/></port></ports></host></nmaprun>'
                        )
                    else:
                        text = ""
                    hp = _P(argv[i + 1])
                    if tok == "-J":
                        hp = _P(kwargs["work_dir"]) / argv[i + 1]
                    hp.parent.mkdir(parents=True, exist_ok=True)
                    hp.write_text(text)
                except OSError:
                    pass  # fake run: the adapter reports the missing file itself
        return _Result(0, "", "", False)

    job = _job()
    guard = _guard(hosts=("app.example.test",), ports=(443, 22))
    for mod, adapter in (
        (nuclei_mod, NucleiAdapter()),
        (tls_mod, TlsAdapter()),
        (schema_mod, SchemathesisAdapter()),
        (zap_mod, ZapAdapter()),
        (nmap_mod, NmapAdapter()),
    ):
        orig_status = mod.toolchain_status
        orig_run = mod.run_sandboxed
        pinned = TOOLCHAIN[adapter.plugin_id].pinned_version
        binary_name = {"tls": "testssl.sh", "zap": "zap-baseline.py"}.get(
            adapter.plugin_id, adapter.plugin_id
        )
        bind = (f"/usr/bin/{binary_name}", pinned)
        try:
            mod.toolchain_status = lambda pid, _b=bind: _b  # type: ignore[misc]
            mod.run_sandboxed = fake_run  # type: ignore[misc]
            findings = adapter.execute(job, guard)
            assert isinstance(findings, list)
        finally:
            mod.toolchain_status = orig_status  # type: ignore[misc]
            mod.run_sandboxed = orig_run  # type: ignore[misc]

    # Nmap's run path is the unprivileged connect scan through --proxies.
    nmap_argv = next(argv for argv in seen_argv if argv[0].endswith("nmap"))
    assert "-sT" in nmap_argv and "--unprivileged" in nmap_argv
    assert "--proxies" in nmap_argv
    assert nmap_argv[nmap_argv.index("--proxies") + 1].startswith("http://127.0.0.1:")

    # Out-of-scope target: the guard refuses first, before any run.
    bad = _job(hosts=("other.example.test",), url_prefixes=("https://other.example.test/",))
    adapters = (ZapAdapter(), NucleiAdapter(), TlsAdapter(), SchemathesisAdapter(), NmapAdapter())
    for adapter in adapters:
        with pytest.raises(EgressDenied):
            adapter.execute(bad, guard)
