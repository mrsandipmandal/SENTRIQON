#!/usr/bin/env python3
"""Install every pinned tool in TOOLCHAIN into the SENTRIQON_TOOLS_DIR layout.

The manifest covers all 16 tools in TOOLCHAIN: the eight recon/discovery
tools plus tls, nmap, schemathesis, trivy, checkov, semgrep, zap, and nuclei.
Each tool is downloaded from its recorded upstream source, checked against the
recorded SHA-256 where an archive is used, installed under
``<tools_dir>/<tool>/<version>/`` (ADR-0016 layout), patched where needed,
given an ``INSTALL.txt`` note, and checked with its version command.
Trivy 0.58.0 comes from the official ``ghcr.io/aquasecurity/trivy:0.58.0``
Linux amd64 image layer because the older GitHub release tarball now returns
HTTP 404; the layer digest and binary version are checked during install.

Local patches applied by this script:
- nikto 2.5.0: ``plugins/nikto_report_json.plugin`` uses ``JSON::PP->new``
  and writes ``msg`` as one JSON-encoded value (upstream 2.5.0 exits 255
  or writes invalid JSON).
- whatweb 0.5.5: the ``whatweb`` wrapper uses ``#!/usr/bin/env sh`` and sets
  ``GEM_PATH`` to the local ``gems/`` folder; ``addressable`` 2.10.0 and
  ``public_suffix`` 7.1.0 are installed there.

Examples:
    python3 scripts/install_pinned_tools.py
    python3 scripts/install_pinned_tools.py --tools-dir /opt/sentriqon-tools --force
    python3 scripts/install_pinned_tools.py --tool nikto --tool whatweb
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class PinnedTool:
    name: str
    version: str
    source: str
    archive_sha256: str
    archive_kind: str  # "zip", "tar.gz", "tar.bz2", or "wheel"
    entry: str  # relative to the version directory
    version_args: tuple[str, ...]
    layout: str  # "binary", "nikto", "whatweb", "tree", "venv", "semgrep", "zap", or "nmap"
    archive_member: str | None = None
    source_prefix: str | None = None
    version_entry: str | None = None
    copy_paths: tuple[str, ...] = field(default_factory=tuple)
    gems: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    version_note: str = ""
    install_lines: tuple[str, ...] = field(default_factory=tuple)
    token_url: str | None = None


_RECON_TOOLS: tuple[PinnedTool, ...] = (
    PinnedTool(
        name="subfinder",
        version="2.6.6",
        source="https://github.com/projectdiscovery/subfinder/releases/download/v2.6.6/subfinder_2.6.6_linux_amd64.zip",
        archive_sha256="6fda32fe1f5750e63fa07c112b1b615d033e425c6dc6659ed8ec61035eb8eba2",
        archive_kind="zip",
        entry="subfinder",
        version_args=("-version",),
        layout="binary",
        archive_member="subfinder",
    ),
    PinnedTool(
        name="httpx",
        version="1.6.9",
        source="https://github.com/projectdiscovery/httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip",
        archive_sha256="c8d36461b5d736e88c3f9104fed15f2112eb7263dbda35fd08aa5a771bddfb5f",
        archive_kind="zip",
        entry="httpx",
        version_args=("-version",),
        layout="binary",
        archive_member="httpx",
    ),
    PinnedTool(
        name="naabu",
        version="2.3.1",
        source="https://github.com/projectdiscovery/naabu/releases/download/v2.3.1/naabu_2.3.1_linux_amd64.zip",
        archive_sha256="834c01c2cdd02efdddb78afee594d1782e704ea6aa7db87e613cf721e11db608",
        archive_kind="zip",
        entry="naabu",
        version_args=("-version",),
        layout="binary",
        archive_member="naabu",
    ),
    PinnedTool(
        name="katana",
        version="1.1.0",
        source="https://github.com/projectdiscovery/katana/releases/download/v1.1.0/katana_1.1.0_linux_amd64.zip",
        archive_sha256="a3af74515c79b0a3e877eab280987b7247161978c49fcad428f00f9452c5bd56",
        archive_kind="zip",
        entry="katana",
        version_args=("-version",),
        layout="binary",
        archive_member="katana",
    ),
    PinnedTool(
        name="nikto",
        version="2.5.0",
        source="https://github.com/sullo/nikto/archive/refs/tags/2.5.0.tar.gz",
        archive_sha256="fb0dc4b2bc92cb31f8069f64ea4d47295bcd11067a7184da955743de7d97709d",
        archive_kind="tar.gz",
        entry="nikto.pl",
        version_args=("-Version",),
        layout="nikto",
        source_prefix="nikto-2.5.0/program",
        install_lines=(
            "(source tree program/ copied to this folder; nikto.pl at root)",
            "local_patch: plugins/nikto_report_json.plugin line 102 uses JSON->new while "
            "only loading JSON::PP; changed to JSON::PP->new (upstream bug in 2.5.0).",
            "local_patch: nikto_report_json.plugin also double-quoted msg (manual quote escape + "
            "JSON::PP::encode then wrapped in quotes), producing invalid JSON; msg is now "
            'JSON-encoded once and written as "msg":<encoded>.',
        ),
    ),
    PinnedTool(
        name="whatweb",
        version="0.5.5",
        source="https://github.com/urbanadventurer/WhatWeb/archive/refs/tags/v0.5.5.tar.gz",
        archive_sha256="96dedb6a377184fb8f5fd3f2a81c26ff8c92c4dc1503ce409793a1e7ab23695d",
        archive_kind="tar.gz",
        entry="whatweb",
        version_args=("--version",),
        layout="whatweb",
        source_prefix="WhatWeb-0.5.5",
        gems=(("public_suffix", "7.1.0"), ("addressable", "2.10.0")),
        install_lines=(
            "(source tree copied here; whatweb wrapper sets GEM_PATH to ./gems for "
            "addressable/public_suffix)",
            "local_patch: whatweb wrapper shebang is #!/usr/bin/env sh (not #!/bin/sh) so the "
            "sandbox does not treat /bin symlink as an interpreter folder and bind / read-only.",
            "gems: public_suffix 7.1.0, addressable 2.10.0 (under gems/)",
        ),
    ),
    PinnedTool(
        name="ffuf",
        version="2.1.0",
        source="https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz",
        archive_sha256="fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5",
        archive_kind="tar.gz",
        entry="ffuf",
        version_args=("-V",),
        layout="binary",
        archive_member="ffuf",
    ),
    PinnedTool(
        name="gobuster",
        version="3.6",
        source="https://github.com/OJ/gobuster/releases/download/v3.6.0/gobuster_Linux_x86_64.tar.gz",
        archive_sha256="871be404ce5f80c96b864586b3caa90f894598d1a8222ae316c19e5f70e04cfc",
        archive_kind="tar.gz",
        entry="gobuster",
        version_args=("version",),
        layout="binary",
        archive_member="gobuster",
        version_note=" (v3.6.0 release; `gobuster version` prints 3.6)",
    ),
)

TOOLS: tuple[PinnedTool, ...] = (
    PinnedTool(
        name="tls",
        version="3.2.3",
        source="https://testssl.sh/testssl.sh-3.2.3.tar.gz",
        archive_sha256="1c4bb10185a67592164eb870c717b8bdd03f290c8d68f9a8c658335ff5ac8b91",
        archive_kind="tar.gz",
        entry="testssl.sh",
        version_args=("--version",),
        layout="tree",
        source_prefix="testssl.sh-3.2.3",
        copy_paths=("testssl.sh", "bin", "etc", "utils"),
        install_lines=(
            "(testssl.sh, bin/, etc/, and utils/ copied from the official 3.2.3 archive)",
        ),
    ),
    PinnedTool(
        name="nmap",
        version="7.95",
        source="https://nmap.org/dist/nmap-7.95.tar.bz2",
        archive_sha256="e14ab530e47b5afd88f1c8a2bac7f89cd8fe6b478e22d255c5b9bddb7a1c5778",
        archive_kind="tar.bz2",
        entry="nmap",
        version_args=("--version",),
        layout="nmap",
        source_prefix="nmap-7.95",
        install_lines=(
            "(built from the official source tarball with configure/make; nmap and share/ copied)",
            "build flags: --without-zenmap --without-ncat --without-ndiff --without-nping",
        ),
    ),
    PinnedTool(
        name="schemathesis",
        version="3.39.0",
        source="https://files.pythonhosted.org/packages/25/64/80494ee2947592346fc16bfc678e06ebbb966090e4ee6c2653428012d231/schemathesis-3.39.0-py3-none-any.whl",
        archive_sha256="d8739f38c0d5a503301598fe16d65c1d92b4dbe393f49bc5208f6945dce0b378",
        archive_kind="wheel",
        entry="schemathesis",
        version_args=("--version",),
        layout="venv",
        install_lines=("(Python wheel installed into ./venv; schemathesis is a root symlink)",),
    ),
    PinnedTool(
        name="trivy",
        version="0.58.0",
        source="https://ghcr.io/v2/aquasecurity/trivy/blobs/sha256:4ea9a0de95f1a41f618768e769b5379991f08173aa44a9597308a75128446d8b",
        archive_sha256="4ea9a0de95f1a41f618768e769b5379991f08173aa44a9597308a75128446d8b",
        archive_kind="tar.gz",
        entry="trivy",
        version_args=("--version",),
        layout="binary",
        archive_member="trivy",
        token_url="https://ghcr.io/token?scope=repository:aquasecurity/trivy:pull",  # noqa: S106
        install_lines=(
            "(binary extracted from the official ghcr.io/aquasecurity/trivy:0.58.0 Linux amd64 "
            "image layer; the GitHub release tarball for 0.58.0 returns HTTP 404 because old "
            "release assets were removed)",
        ),
    ),
    PinnedTool(
        name="checkov",
        version="3.2.0",
        source="https://github.com/bridgecrewio/checkov/releases/download/3.2.0/checkov_linux_X86_64_3.2.0.zip",
        archive_sha256="7c22d7717e62a7038c375f82892a7c81eebf217884d330aa8c6585256aa39eea",
        archive_kind="zip",
        entry="checkov",
        version_args=("--version",),
        layout="binary",
        archive_member="checkov",
    ),
    PinnedTool(
        name="semgrep",
        version="1.80.0",
        source="https://files.pythonhosted.org/packages/2e/04/cffa2100435804a81c5c4e48322adaa8013a203fe4b40d4c1f1fda45c523/semgrep-1.80.0-cp38.cp39.cp310.cp311.py37.py38.py39.py310.py311-none-any.whl",
        archive_sha256="81f7bd39917f7f9019ebba15bab0c974af4fc1a9344eef328f3f9af12653de35",
        archive_kind="wheel",
        entry="semgrep",
        version_args=("-version",),
        layout="semgrep",
        version_entry="semgrep-core",
        install_lines=(
            "(Python wheel installed into ./venv; root semgrep -> venv/bin/pysemgrep)",
            "semgrep-core copied from the installed semgrep package beside the root entry",
        ),
    ),
    PinnedTool(
        name="zap",
        version="2.15.0",
        source="https://github.com/zaproxy/zap-archive/releases/download/zap-v2.15.0/ZAP_2.15.0_Linux.tar.gz",
        archive_sha256="6410e196baab458a9204e29aafb5745fca003a2a6c0386f2c6e5c04b67621fa7",
        archive_kind="tar.gz",
        entry="zap.sh",
        version_args=("-version",),
        layout="zap",
        install_lines=(
            "(ZAP Linux tree copied to ./zap; root zap.sh and zap-baseline.py symlink into it)",
            "(python-owasp-zap-v2.4 0.1.0 installed into ./venv for zap-baseline.py)",
        ),
    ),
    PinnedTool(
        name="nuclei",
        version="3.3.0",
        source="https://github.com/projectdiscovery/nuclei/releases/download/v3.3.0/nuclei_3.3.0_linux_amd64.zip",
        archive_sha256="235f264d32e47e1ccf58d534e2eb4d0d4eeb47f1cae1ebb30a584b8b52565202",
        archive_kind="zip",
        entry="nuclei",
        version_args=("--version",),
        layout="binary",
        archive_member="nuclei",
    ),
) + _RECON_TOOLS

_BY_NAME = {tool.name: tool for tool in TOOLS}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _registry_bearer_token(token_url: str) -> str:
    request = urllib.request.Request(  # noqa: S310 - fixed HTTPS URL from the manifest
        token_url, headers={"User-Agent": "sentriqon-pinned-tool-installer"}
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - fixed HTTPS URL
        return json.load(response)["token"]


def _download(url: str, destination: Path, *, token_url: str | None = None) -> None:
    headers = {"User-Agent": "sentriqon-pinned-tool-installer"}
    if token_url is not None:
        headers["Authorization"] = f"Bearer {_registry_bearer_token(token_url)}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - fixed HTTPS URL from manifest
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - fixed HTTPS URL
        with destination.open("wb") as output:
            shutil.copyfileobj(response, output)


def _checked_member(root: Path, name: str) -> None:
    target = (root / name).resolve()
    if target != root and root not in target.parents:
        raise RuntimeError(f"archive member escapes destination: {name!r}")


def _extract_archive(archive: Path, kind: str, destination: Path) -> None:
    if kind == "zip":
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                _checked_member(destination, info.filename)
            bundle.extractall(destination)  # noqa: S202 - hashed archive, paths checked
        return
    modes = {"tar.gz": "r:gz", "tar.bz2": "r:bz2"}
    if kind not in modes:
        raise RuntimeError(f"unsupported archive kind: {kind!r}")
    with tarfile.open(archive, modes[kind]) as bundle:
        members = bundle.getmembers()
        for member in members:
            _checked_member(destination, member.name)
        bundle.extractall(  # noqa: S202 - hashed archive, paths checked
            destination, filter="data"
        )


def _install_binary(tool: PinnedTool, archive: Path, destination: Path) -> None:
    if tool.archive_member is None:
        raise RuntimeError(f"{tool.name}: archive member is not configured")
    if tool.archive_kind == "zip":
        with zipfile.ZipFile(archive) as bundle:
            info = next(
                (
                    item
                    for item in bundle.infolist()
                    if Path(item.filename).name == tool.archive_member
                ),
                None,
            )
            if info is None:
                raise RuntimeError(f"{tool.name}: archive member {tool.archive_member!r} not found")
            output = destination / tool.entry
            with bundle.open(info) as source, output.open("wb") as target:
                shutil.copyfileobj(source, target)
    else:
        with tarfile.open(archive, "r:gz") as bundle:
            member = next(
                (
                    item
                    for item in bundle.getmembers()
                    if item.isfile() and Path(item.name).name == tool.archive_member
                ),
                None,
            )
            if member is None:
                raise RuntimeError(f"{tool.name}: archive member {tool.archive_member!r} not found")
            source_file = bundle.extractfile(member)
            if source_file is None:
                raise RuntimeError(f"{tool.name}: cannot read archive member")
            output = destination / tool.entry
            with source_file, output.open("wb") as target:
                shutil.copyfileobj(source_file, target)
    output.chmod(0o755)


def _patch_nikto_reporter(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    patched = {"escape": 0, "json": 0, "msg": 0}
    output: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('$msg =~ s/"') and stripped.endswith("/g;"):
            patched["escape"] += 1
            continue
        if "JSON->new->encode($msg)" in line:
            line = line.replace("JSON->new->encode($msg)", "JSON::PP->new->encode($msg)")
            patched["json"] += 1
        if "$line .= " in line and "$msg" in line:
            line = '    $line .= "\\"msg\\":" . $msg;\n'
            patched["msg"] += 1
        output.append(line)
    if any(count != 1 for count in patched.values()):
        raise RuntimeError(f"{path}: unexpected upstream JSON reporter shape")
    path.write_text("".join(output), encoding="utf-8")


def _install_nikto(tool: PinnedTool, extracted: Path, destination: Path) -> None:
    if tool.source_prefix is None:
        raise RuntimeError(f"{tool.name}: source prefix is not configured")
    source = extracted / tool.source_prefix
    if not source.is_dir():
        raise RuntimeError(f"{tool.name}: extracted tree {tool.source_prefix!r} not found")
    shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=True)
    for script in ("nikto.pl", "replay.pl"):
        script_path = destination / script
        if script_path.is_file():
            script_path.chmod(0o755)
    reporter = destination / "plugins" / "nikto_report_json.plugin"
    if not reporter.is_file():
        raise RuntimeError(f"{tool.name}: JSON reporter plugin not found")
    _patch_nikto_reporter(reporter)


def _install_whatweb(tool: PinnedTool, extracted: Path, destination: Path) -> None:
    if tool.source_prefix is None:
        raise RuntimeError(f"{tool.name}: source prefix is not configured")
    source = extracted / tool.source_prefix
    if not source.is_dir():
        raise RuntimeError(f"{tool.name}: extracted tree {tool.source_prefix!r} not found")
    shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=True)
    upstream = destination / "whatweb"
    if not upstream.is_file():
        raise RuntimeError(f"{tool.name}: upstream whatweb file not found")
    upstream.replace(destination / "whatweb.rb")

    ruby = shutil.which("ruby")
    gem = shutil.which("gem")
    if ruby is None or gem is None:
        raise RuntimeError("whatweb requires ruby and gem on PATH")
    gems_dir = destination / "gems"
    gems_dir.mkdir()
    for name, version in tool.gems:
        subprocess.run(  # noqa: S603 - fixed gem argv, no shell
            [
                gem,
                "install",
                "--install-dir",
                str(gems_dir),
                "--no-document",
                name,
                "-v",
                version,
            ],
            check=True,
            stdin=subprocess.DEVNULL,
        )
    for name, version in tool.gems:
        if not (gems_dir / "specifications" / f"{name}-{version}.gemspec").is_file():
            raise RuntimeError(f"{tool.name}: gem {name} {version} was not installed")

    wrapper = destination / "whatweb"
    wrapper.write_text(
        "#!/usr/bin/env sh\n"
        'DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        f'GEM_PATH="$DIR/gems${{GEM_PATH:+:$GEM_PATH}}" exec {ruby} "$DIR/whatweb.rb" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)


def _run_checked(argv: list[str], *, cwd: Path | None = None) -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        output = ((result.stdout or "") + (result.stderr or ""))[-500:]
        raise RuntimeError(f"command failed ({result.returncode}): {argv[0]}: {output}")


def _make_venv(destination: Path) -> Path:
    venv = destination / "venv"
    python = shutil.which("python3") or sys.executable
    _run_checked([python, "-m", "venv", str(venv)])
    return venv


def _pip_install(venv: Path, requirement: str) -> None:
    python = venv / "bin" / "python"
    _run_checked([str(python), "-m", "pip", "install", "--no-cache-dir", requirement])


def _install_tree(tool: PinnedTool, extracted: Path, destination: Path) -> None:
    if tool.source_prefix is None:
        raise RuntimeError(f"{tool.name}: source prefix is not configured")
    source = extracted / tool.source_prefix
    if not source.is_dir():
        raise RuntimeError(f"{tool.name}: extracted tree {tool.source_prefix!r} not found")
    paths = tool.copy_paths or (item.name for item in source.iterdir())
    for name in paths:
        src = source / name
        if not src.exists():
            raise RuntimeError(f"{tool.name}: source path {name!r} not found")
        target = destination / name
        if src.is_dir():
            shutil.copytree(src, target, dirs_exist_ok=True, symlinks=True)
        else:
            shutil.copy2(src, target)
    entry = destination / tool.entry
    if entry.is_file():
        entry.chmod(0o755)


def _install_venv(tool: PinnedTool, archive: Path, destination: Path) -> None:
    venv = _make_venv(destination)
    _pip_install(venv, str(archive))
    script = venv / "bin" / tool.entry
    if not script.is_file():
        raise RuntimeError(f"{tool.name}: venv entry point not found")
    (destination / tool.entry).symlink_to(script.relative_to(destination))


def _install_semgrep(tool: PinnedTool, archive: Path, destination: Path) -> None:
    venv = _make_venv(destination)
    _pip_install(venv, str(archive))
    pysemgrep = venv / "bin" / "pysemgrep"
    entry = pysemgrep if pysemgrep.is_file() else venv / "bin" / "semgrep"
    if not entry.is_file():
        raise RuntimeError(f"{tool.name}: semgrep entry point not found")
    (destination / "semgrep").symlink_to(entry.relative_to(destination))
    cores = sorted(venv.glob("lib/python*/site-packages/semgrep/bin/semgrep-core"))
    if not cores:
        raise RuntimeError(f"{tool.name}: bundled semgrep-core not found")
    shutil.copy2(cores[0], destination / "semgrep-core")
    (destination / "semgrep-core").chmod(0o755)


def _install_zap(tool: PinnedTool, extracted: Path, destination: Path) -> None:
    zap_dirs = sorted(
        path.parent
        for path in extracted.rglob("zap.sh")
        if (path.parent / "zap-baseline.py").is_file()
    )
    if not zap_dirs:
        raise RuntimeError(f"{tool.name}: ZAP tree with zap.sh and zap-baseline.py not found")
    shutil.copytree(zap_dirs[0], destination / "zap", symlinks=True)
    venv = _make_venv(destination)
    _pip_install(venv, "python-owasp-zap-v2.4==0.1.0")
    for name in ("zap.sh", "zap-baseline.py"):
        link = destination / name
        link.symlink_to(Path("zap") / name)
    (destination / "zap.sh").chmod(0o755)


def _install_nmap(tool: PinnedTool, extracted: Path, destination: Path) -> None:
    if tool.source_prefix is None:
        raise RuntimeError(f"{tool.name}: source prefix is not configured")
    source = extracted / tool.source_prefix
    if not source.is_dir():
        raise RuntimeError(f"{tool.name}: extracted tree {tool.source_prefix!r} not found")
    make = shutil.which("make")
    if make is None:
        raise RuntimeError(f"{tool.name}: make is not on PATH")
    with tempfile.TemporaryDirectory(prefix="sentriqon-nmap-build-") as build_tmp:
        prefix = Path(build_tmp) / "prefix"
        _run_checked(
            [
                "./configure",
                f"--prefix={prefix}",
                "--without-zenmap",
                "--without-ncat",
                "--without-ndiff",
                "--without-nping",
            ],
            cwd=source,
        )
        _run_checked([make, f"-j{os.cpu_count() or 1}"], cwd=source)
        _run_checked([make, "install"], cwd=source)
        binary = prefix / "bin" / "nmap"
        if not binary.is_file():
            raise RuntimeError(f"{tool.name}: built nmap binary not found")
        shutil.copy2(binary, destination / "nmap")
        (destination / "nmap").chmod(0o755)
        share = prefix / "share" / "nmap"
        if share.is_dir():
            shutil.copytree(share, destination / "share" / "nmap", symlinks=True)


def _rewrite_venv_prefix(destination: Path, old_prefix: Path) -> None:
    old = str(old_prefix)
    new = str(destination)
    bin_dir = destination / "venv" / "bin"
    if not bin_dir.is_dir():
        return
    for path in bin_dir.iterdir():
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if old in text:
            path.write_text(text.replace(old, new), encoding="utf-8")


def _write_install_note(tool: PinnedTool, destination: Path) -> None:
    hash_key = {
        "zip": "zip_sha256",
        "wheel": "wheel_sha256",
        "tar.gz": "tar_sha256",
        "tar.bz2": "tar_sha256",
    }.get(tool.archive_kind, "archive_sha256")
    lines = [
        f"tool: {tool.name}",
        f"version: {tool.version}{tool.version_note}",
        f"source: {tool.source}",
        *tool.install_lines,
        f"{hash_key}: {tool.archive_sha256}",
        "checksum: recorded hash matched by scripts/install_pinned_tools.py",
    ]
    (destination / "INSTALL.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _check_version(tool: PinnedTool, destination: Path) -> None:
    entry = destination / (tool.version_entry or tool.entry)
    if not entry.is_file():
        raise RuntimeError(f"{tool.name}: entry point {entry} not found")
    result = subprocess.run(  # noqa: S603 - fixed entry point argv, no shell
        [str(entry), *tool.version_args],
        cwd=destination,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
        check=False,
    )
    output = (result.stdout or "") + (result.stderr or "")
    if tool.version not in output:
        raise RuntimeError(
            f"{tool.name}: version check failed (exit {result.returncode}): {output[-300:]}"
        )


def install_tool(tool: PinnedTool, tools_dir: Path, *, force: bool) -> None:
    destination = tools_dir / tool.name / tool.version
    if destination.exists() and not force:
        print(f"{tool.name}: already installed at {destination} (use --force to reinstall)")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = destination.parent / f".{tool.version}.tmp-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir()
    moved = False
    try:
        with tempfile.TemporaryDirectory(prefix=f"sentriqon-{tool.name}-") as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "archive"
            print(f"{tool.name}: downloading {tool.source}")
            _download(tool.source, archive, token_url=tool.token_url)
            actual = _sha256(archive)
            if actual != tool.archive_sha256:
                raise RuntimeError(
                    f"{tool.name}: sha256 mismatch: expected {tool.archive_sha256}, got {actual}"
                )
            if tool.layout == "binary":
                _install_binary(tool, archive, staging)
            elif tool.layout == "venv":
                _install_venv(tool, archive, staging)
            elif tool.layout == "semgrep":
                _install_semgrep(tool, archive, staging)
            else:
                extracted = tmp_path / "extracted"
                extracted.mkdir()
                _extract_archive(archive, tool.archive_kind, extracted)
                if tool.layout == "nikto":
                    _install_nikto(tool, extracted, staging)
                elif tool.layout == "whatweb":
                    _install_whatweb(tool, extracted, staging)
                elif tool.layout == "tree":
                    _install_tree(tool, extracted, staging)
                elif tool.layout == "zap":
                    _install_zap(tool, extracted, staging)
                elif tool.layout == "nmap":
                    _install_nmap(tool, extracted, staging)
                else:
                    raise RuntimeError(f"{tool.name}: unknown layout {tool.layout!r}")
        _write_install_note(tool, staging)
        if destination.exists():
            shutil.rmtree(destination)
        staging.rename(destination)
        moved = True
        _rewrite_venv_prefix(destination, staging)
        _check_version(tool, destination)
        print(f"installed {tool.name} {tool.version} -> {destination}")
    except Exception:
        if moved:
            shutil.rmtree(destination, ignore_errors=True)
        else:
            shutil.rmtree(staging, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install all pinned TOOLCHAIN tools with local patches."
    )
    parser.add_argument(
        "--tools-dir",
        type=Path,
        default=None,
        help="install root (default: SENTRIQON_TOOLS_DIR or ~/.local/sentriqon-tools)",
    )
    parser.add_argument(
        "--tool",
        action="append",
        choices=sorted(_BY_NAME),
        help="install only this tool (repeatable); default installs all pinned tools",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="reinstall even if the version folder already exists",
    )
    args = parser.parse_args(argv)

    if args.tools_dir is not None:
        tools_dir = args.tools_dir.expanduser()
    elif os.environ.get("SENTRIQON_TOOLS_DIR"):
        tools_dir = Path(os.environ["SENTRIQON_TOOLS_DIR"]).expanduser()
    else:
        tools_dir = Path.home() / ".local" / "sentriqon-tools"

    selected = [tool for tool in TOOLS if args.tool is None or tool.name in args.tool]
    failed = False
    for tool in selected:
        try:
            install_tool(tool, tools_dir, force=args.force)
        except (
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
            tarfile.TarError,
            zipfile.BadZipFile,
        ) as exc:
            failed = True
            print(f"error installing {tool.name}: {exc}", file=sys.stderr)
    if failed:
        return 1
    print(f"all selected tools installed under {tools_dir}")
    print(f"set SENTRIQON_TOOLS_DIR={tools_dir} for health checks and scans")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
