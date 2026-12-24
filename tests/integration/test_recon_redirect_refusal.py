"""Integration test: a real recon tool run hits an out-of-scope redirect.

Two loopback HTTP servers stand in for the lab. The in-scope server answers
with a 302 whose ``Location`` points at ``other.example.test`` (a second
loopback server behind an out-of-scope host name). The real installed pinned
``httpx`` binary runs through the adapter's ``execute()`` path, the sandbox
and ``ScopedProxy``.

The production adapters do not follow redirects. The tests add the tools'
documented redirect-follow flags (httpx ``-fr``, ffuf ``-r``) to the real
argv so each tool asks the proxy for the second destination. The proxy must
refuse it (403), log the refused destination, and the second server must
receive no request. Each adapter must still keep its in-scope findings and
must not report the out-of-scope host as a finding location.
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path

import pytest

from sentriqon_api.scanning.adapters.ffuf_scan import FfufAdapter
from sentriqon_api.scanning.adapters.httpx_scan import HttpxAdapter
from sentriqon_api.scanning.contracts import JobSpec
from sentriqon_api.scanning.egress import EgressGuard
from sentriqon_api.scanning.toolchain import resolve_tool_binary
from tests.integration._redirect_lab import (
    OUT_OF_SCOPE_HOST,
    RedirectHandler,
    SecondHopHandler,
    allow_loopback_egress,
    assert_proxy_refused,
    lab_server,
)


class _RedirectFollowingHttpxAdapter(HttpxAdapter):
    """Real httpx adapter, with the tool's redirect-follow flag enabled."""

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        argv = super().build_argv(job, guard, output_path, proxy_url=proxy_url)
        return [argv[0], "-fr", *argv[1:]]


class _RedirectFollowingFfufAdapter(FfufAdapter):
    """Real ffuf adapter, with the tool's redirect-follow flag enabled."""

    def build_argv(
        self,
        job: JobSpec,
        guard: EgressGuard,
        output_path: str,
        proxy_url: str | None = None,
    ) -> list[str]:
        argv = super().build_argv(job, guard, output_path, proxy_url=proxy_url)
        return [*argv, "-r"]


def _require_sandboxed_tool(
    monkeypatch: pytest.MonkeyPatch, plugin_id: str, host_tools_dir: str | None = None
) -> None:
    if shutil.which("bwrap") is None or shutil.which("systemd-run") is None:
        pytest.skip("sandbox (bwrap + systemd-run) not available on this host")
    # tests/conftest.py clears SENTRIQON_TOOLS_DIR for isolation. Try the
    # host value first, then the default local install folder, so a wrong
    # host value cannot hide an installed binary.
    candidates = [Path.home() / ".local" / "sentriqon-tools"]
    if host_tools_dir:
        candidates.insert(0, Path(host_tools_dir).expanduser())
    monkeypatch.setenv("SENTRIQON_SANDBOX_BINARY_TOOLS", "1")
    for tools_dir in candidates:
        monkeypatch.setenv("SENTRIQON_TOOLS_DIR", str(tools_dir))
        if resolve_tool_binary(plugin_id) is not None:
            return
    pytest.skip(f"pinned {plugin_id} binary is not installed")


def _guard_and_job(
    base_url: str, first_port: int, second_port: int, *, rate: int
) -> tuple[EgressGuard, JobSpec]:
    guard = EgressGuard(
        allowed_hosts=frozenset({"127.0.0.1"}),
        url_prefixes=(base_url,),
        allowed_ports=frozenset({first_port, second_port}),
        allow_private=True,
        resolver=lambda _host: ["127.0.0.1"],
    )
    job = JobSpec(
        scan_id="redirect-refusal",
        tenant_id="lab",
        target_id="lab-fixture",
        profile="safe_active",
        environment="lab",
        hosts=("127.0.0.1",),
        url_prefixes=(base_url,),
        ports=(first_port, second_port),
        allowed_test_categories=("web",),
        max_requests_per_second=rate,
        max_concurrency=1,
        max_duration_seconds=30,
        allow_private=True,
    )
    return guard, job


def test_real_httpx_run_refuses_out_of_scope_redirect_destination(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    host_tools_dir: str | None,
) -> None:
    _require_sandboxed_tool(monkeypatch, "httpx", host_tools_dir)
    allow_loopback_egress(monkeypatch)
    RedirectHandler.hits = []
    SecondHopHandler.hits = []

    with (
        lab_server(SecondHopHandler) as second_port,
        lab_server(RedirectHandler) as first_port,
    ):
        RedirectHandler.location = f"http://{OUT_OF_SCOPE_HOST}:{second_port}/secret"
        base_url = f"http://127.0.0.1:{first_port}/"
        guard, job = _guard_and_job(base_url, first_port, second_port, rate=4)
        with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
            findings = _RedirectFollowingHttpxAdapter().execute(job, guard)

    assert RedirectHandler.hits == ["/"]
    assert SecondHopHandler.hits == []
    assert_proxy_refused(caplog, OUT_OF_SCOPE_HOST, second_port)
    # httpx followed the redirect, saw the proxy's 403, and reported the
    # in-scope URL with that status. No out-of-scope host becomes a finding.
    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "recon_live_host"
    assert finding.affected_location == base_url
    assert finding.raw["status"] == 403
    assert all(OUT_OF_SCOPE_HOST not in item.affected_location for item in findings)


def test_real_ffuf_run_refuses_out_of_scope_redirect_destination(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    host_tools_dir: str | None,
) -> None:
    _require_sandboxed_tool(monkeypatch, "ffuf", host_tools_dir)
    allow_loopback_egress(monkeypatch)
    RedirectHandler.hits = []
    SecondHopHandler.hits = []

    with (
        lab_server(SecondHopHandler) as second_port,
        lab_server(RedirectHandler) as first_port,
    ):
        RedirectHandler.location = f"http://{OUT_OF_SCOPE_HOST}:{second_port}/secret"
        base_url = f"http://127.0.0.1:{first_port}/"
        guard, job = _guard_and_job(base_url, first_port, second_port, rate=20)
        with caplog.at_level(logging.WARNING, logger="sentriqon_api.scanning.proxy"):
            findings = _RedirectFollowingFfufAdapter().execute(job, guard)

    assert RedirectHandler.hits
    assert SecondHopHandler.hits == []
    assert_proxy_refused(caplog, OUT_OF_SCOPE_HOST, second_port)
    # ffuf followed each redirect, saw the proxy's 403, and kept the in-scope
    # discovered paths. No out-of-scope host becomes a finding location.
    assert findings
    assert all(item.category == "web_discovered_path" for item in findings)
    assert all(item.affected_location.startswith(base_url) for item in findings)
    assert all(OUT_OF_SCOPE_HOST not in item.affected_location for item in findings)
    assert all(item.raw["status"] == 403 for item in findings)
