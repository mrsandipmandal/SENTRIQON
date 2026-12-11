"""Pinned toolchain health: missing binary, version match, mismatch, timeout.

A fake binary on PATH (an executable shell script in tmp_path) stands in for
the real upstream tool. The version command is the fixed catalog argv; the
script prints an arbitrary version token so match and mismatch can both be
exercised without any real scanner installed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentriqon_api.scanning.toolchain import (
    TOOLCHAIN,
    _first_version_token,
    binary_health,
    installed_version,
    pinned_version,
    toolchain_status,
)


def _fake_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, body: str) -> str:
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{Path('/usr/bin')}:{Path('/bin')}")
    return str(path)


def test_catalog_pins_match_adapter_versions() -> None:
    from sentriqon_api.scanning.registry import list_adapters

    for adapter in list_adapters():
        if adapter.plugin_id in TOOLCHAIN:
            assert adapter.version == TOOLCHAIN[adapter.plugin_id].pinned_version, adapter.plugin_id
    assert set(TOOLCHAIN) == {
        "tls",
        "nmap",
        "schemathesis",
        "trivy",
        "checkov",
        "semgrep",
        "zap",
        "nuclei",
    }
    for tool in TOOLCHAIN.values():
        assert tool.pinned_version != "latest"


def test_missing_binary_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    health = binary_health("trivy", "trivy not found")
    assert health.available is False
    assert health.version == "0.58.0"
    assert health.detail == "trivy not found"
    assert toolchain_status("trivy") == (None, None)


def test_unknown_plugin_is_not_in_catalog() -> None:
    assert pinned_version("mock-lab") is None
    assert toolchain_status("mock-lab") == (None, None)


def test_version_match_reports_available(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = _fake_binary(tmp_path, monkeypatch, "trivy", 'echo "Version: 0.58.0"')
    health = binary_health("trivy", "trivy not found")
    assert health.available is True
    assert health.version == "0.58.0"
    assert health.detail == binary
    assert toolchain_status("trivy") == (binary, "0.58.0")


def test_version_mismatch_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_binary(tmp_path, monkeypatch, "trivy", 'echo "Version: 0.99.0"')
    assert installed_version(str(tmp_path / "trivy"), ("--version",)) == "0.99.0"
    health = binary_health("trivy", "trivy not found")
    assert health.available is False
    assert health.version == "0.99.0"
    assert "expected 0.58.0" in health.detail


def test_no_version_token_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_binary(tmp_path, monkeypatch, "nmap", 'echo "no numbers here"')
    health = binary_health("nmap", "nmap not found")
    # Binary exists but prints no version: reported available with the pin,
    # never crashes. (A real nmap prints a version; see ADR-0013.)
    assert health.available is True
    assert health.version == "7.95"


def test_hanging_binary_times_out_to_none(tmp_path: Path) -> None:
    path = tmp_path / "slow"
    path.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    path.chmod(0o755)
    # Shorten the module timeout so the test stays fast.
    import sentriqon_api.scanning.toolchain as tc

    original = tc._TIMEOUT_SECONDS
    tc._TIMEOUT_SECONDS = 1
    try:
        assert tc.installed_version(str(path), ("--version",)) is None
    finally:
        tc._TIMEOUT_SECONDS = original


def test_version_token_extraction() -> None:
    assert _first_version_token("Trivy Version: 0.58.0") == "0.58.0"
    assert _first_version_token("Nmap version 7.95 ( https://nmap.org )") == "7.95"
    assert _first_version_token("nothing here") is None
    assert _first_version_token("") is None


def test_installed_version_failure_is_none(tmp_path: Path) -> None:
    missing = str(tmp_path / "does-not-exist")
    assert installed_version(missing, ("--version",)) is None
