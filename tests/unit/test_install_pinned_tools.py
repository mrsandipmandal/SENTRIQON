"""Pinned tool installer manifest and local patch tests (no network)."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import Any

import pytest

from sentriqon_api.scanning.toolchain import TOOLCHAIN

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install_pinned_tools.py"

_EXPECTED_HASHES = {
    "tls": "1c4bb10185a67592164eb870c717b8bdd03f290c8d68f9a8c658335ff5ac8b91",
    "nmap": "e14ab530e47b5afd88f1c8a2bac7f89cd8fe6b478e22d255c5b9bddb7a1c5778",
    "schemathesis": "d8739f38c0d5a503301598fe16d65c1d92b4dbe393f49bc5208f6945dce0b378",
    "trivy": "4ea9a0de95f1a41f618768e769b5379991f08173aa44a9597308a75128446d8b",
    "checkov": "7c22d7717e62a7038c375f82892a7c81eebf217884d330aa8c6585256aa39eea",
    "semgrep": "81f7bd39917f7f9019ebba15bab0c974af4fc1a9344eef328f3f9af12653de35",
    "zap": "6410e196baab458a9204e29aafb5745fca003a2a6c0386f2c6e5c04b67621fa7",
    "nuclei": "235f264d32e47e1ccf58d534e2eb4d0d4eeb47f1cae1ebb30a584b8b52565202",
    "subfinder": "6fda32fe1f5750e63fa07c112b1b615d033e425c6dc6659ed8ec61035eb8eba2",
    "httpx": "c8d36461b5d736e88c3f9104fed15f2112eb7263dbda35fd08aa5a771bddfb5f",
    "naabu": "834c01c2cdd02efdddb78afee594d1782e704ea6aa7db87e613cf721e11db608",
    "katana": "a3af74515c79b0a3e877eab280987b7247161978c49fcad428f00f9452c5bd56",
    "nikto": "fb0dc4b2bc92cb31f8069f64ea4d47295bcd11067a7184da955743de7d97709d",
    "whatweb": "96dedb6a377184fb8f5fd3f2a81c26ff8c92c4dc1503ce409793a1e7ab23695d",
    "ffuf": "fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5",
    "gobuster": "871be404ce5f80c96b864586b3caa90f894598d1a8222ae316c19e5f70e04cfc",
}


def _load_installer() -> Any:
    spec = importlib.util.spec_from_file_location("sentriqon_install_pinned_tools", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_manifest_matches_toolchain_versions_and_hashes() -> None:
    module = _load_installer()
    tools = {tool.name: tool for tool in module.TOOLS}

    assert len(module.TOOLS) == len(tools) == len(TOOLCHAIN)
    assert set(tools) == set(TOOLCHAIN) == set(_EXPECTED_HASHES)
    for name, expected in TOOLCHAIN.items():
        tool = tools[name]
        assert tool.version == expected.pinned_version, name
        assert tool.archive_sha256 == _EXPECTED_HASHES[name], name
        assert re.fullmatch(r"[0-9a-f]{64}", tool.archive_sha256), name
        assert tool.source.startswith("https://"), name


def test_trivy_uses_official_ghcr_image_layer_source() -> None:
    module = _load_installer()
    tool = module._BY_NAME["trivy"]
    assert tool.source == (
        "https://ghcr.io/v2/aquasecurity/trivy/blobs/sha256:" + _EXPECTED_HASHES["trivy"]
    )
    assert tool.token_url == "https://ghcr.io/token?scope=repository:aquasecurity/trivy:pull"
    assert tool.archive_member == "trivy"
    assert any("ghcr.io/aquasecurity/trivy:0.58.0" in line for line in tool.install_lines)


def test_nikto_reporter_patch_is_applied_and_checked(tmp_path: Path) -> None:
    module = _load_installer()
    plugin = tmp_path / "nikto_report_json.plugin"
    upstream = (
        '    $msg =~ s/"/\\\\"/g;\n'
        "    $msg = JSON->new->encode($msg);\n"
        '    $line .= "\\"msg\\":\\"" . $msg . "\\",";\n'
    )
    plugin.write_text(upstream, encoding="utf-8")

    module._patch_nikto_reporter(plugin)
    patched = plugin.read_text(encoding="utf-8")
    assert '$msg =~ s/"/\\\\"/g;' not in patched
    assert "JSON->new->encode" not in patched
    assert "$msg = JSON::PP->new->encode($msg);" in patched
    assert '$line .= "\\"msg\\":" . $msg;' in patched

    plugin.write_text("unexpected upstream content\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unexpected upstream JSON reporter shape"):
        module._patch_nikto_reporter(plugin)


def test_whatweb_wrapper_and_gems_are_installed_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_installer()
    tool = module._BY_NAME["whatweb"]
    extracted = tmp_path / "extracted"
    source = extracted / tool.source_prefix
    source.mkdir(parents=True)
    (source / "whatweb").write_text("upstream whatweb\n", encoding="utf-8")
    destination = tmp_path / "installed"

    calls: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        return {"ruby": "/usr/bin/ruby", "gem": "/usr/bin/gem"}.get(name)

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        calls.append(list(argv))
        gems_dir = Path(argv[argv.index("--install-dir") + 1])
        name = argv[argv.index("--no-document") + 1]
        version = argv[argv.index("-v") + 1]
        specs = gems_dir / "specifications"
        specs.mkdir(parents=True, exist_ok=True)
        (specs / f"{name}-{version}.gemspec").write_text("", encoding="utf-8")
        return None

    monkeypatch.setattr(module.shutil, "which", fake_which)
    monkeypatch.setattr(module.subprocess, "run", fake_run)

    module._install_whatweb(tool, extracted, destination)

    assert (destination / "whatweb.rb").read_text(encoding="utf-8") == "upstream whatweb\n"
    wrapper = destination / "whatweb"
    assert wrapper.is_file()
    assert wrapper.stat().st_mode & 0o111
    text = wrapper.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env sh\n")
    assert 'GEM_PATH="$DIR/gems${GEM_PATH:+:$GEM_PATH}"' in text
    assert 'exec /usr/bin/ruby "$DIR/whatweb.rb" "$@"' in text
    installed = [
        (call[call.index("--no-document") + 1], call[call.index("-v") + 1]) for call in calls
    ]
    assert installed == [
        ("public_suffix", "7.1.0"),
        ("addressable", "2.10.0"),
    ]
