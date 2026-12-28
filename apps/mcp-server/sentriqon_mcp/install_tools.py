#!/usr/bin/env python3
"""Install every pinned tool in TOOLCHAIN into the SENTRIQON_TOOLS_DIR layout.

Run with ``sentriqon setup install tools`` (or ``python3 scripts/install_pinned_tools.py``
from a source checkout).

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
    sentriqon setup install tools
    sentriqon setup install tools --tools-dir /opt/sentriqon-tools --force
    sentriqon setup install tools --tool nikto --tool whatweb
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
from collections.abc import Sequence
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


_SCHEMATHESIS_DEPENDENCIES = (
    "anyio==4.16.0 --hash=sha256:c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026",
    "arrow==1.4.0 --hash=sha256:749f0769958ebdc79c173ff0b0670d59051a535fa26e8eba02953dc19eb43205",
    "attrs==26.1.0 --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309",
    "backoff==2.2.1 --hash=sha256:63579f9a0628e06278f7e47b7d7d5b6ce20dc65c5e96a6f3ca99a6adca0396e8",
    "certifi==2026.11.20 "
    "--hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
    "charset-normalizer==3.5.3 "
    "--hash=sha256:ee9de080e8d6221bbe4ba2667367b1cee0f47a53f60ffc5e431b698cd2f2b214",
    "click==8.5.1 --hash=sha256:8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37",
    "colorama==0.4.6 "
    "--hash=sha256:4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6",
    "fqdn==1.6.0 --hash=sha256:6c793c312ccfa29981e1135b3ef5e1277ebe639731a6b0f7350d90e96e63f0b4",
    "graphql-core==3.3.2 "
    "--hash=sha256:d83f49ee18d2db89fb575dab6ffefa8aa1bf5f60dff8a6781db6f63420041348",
    "h11==0.16.0 --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86",
    "harfile==0.7.1 --hash=sha256:0b5a99adca97808da1ee2d9b9d4f9cafe252c1763ea9eacb26c208b16a65eca3",
    "httpcore==1.0.9 "
    "--hash=sha256:2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55",
    "httpx==0.29.0 --hash=sha256:6734dcf742ced6e8018e45d3f9f7728975b6b3e1085a24f3e2c056069d858bd1",
    "hypothesis==6.173.2 "
    "--hash=sha256:1fc0e4e44f91ace2f02bfef9938e75fcb8cfecc6893d3c23a8289ed7a4cfbf33",
    "hypothesis-graphql==0.13.7 "
    "--hash=sha256:6e07e0b86dcb1443eacd0765f6adcce45a9b6f0035805b3febde61d943e5375e",
    "hypothesis-jsonschema==0.23.2 "
    "--hash=sha256:7f591c2534830919342474c4adebb03c19879cdad9a7cb44d4c9d9da45dcdae3",
    "idna==3.22 --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4",
    "iniconfig==2.3.1 "
    "--hash=sha256:9121e2c1fdb355232495be3194c8dfe87ccc2d5dee45947b78e68f499790d7a7",
    "isoduration==20.11.0 "
    "--hash=sha256:b2904c2a4228c3d44f409c8ae8e2370eb21a26f7ac2ec5446df141dde3452042",
    "jsonpointer==3.12 "
    "--hash=sha256:89f391335ee2719ae72149e1bf30a4d4c7c5d92f15a3f53faa8d20cc7c6c7f19",
    "jsonschema==4.26.0 "
    "--hash=sha256:d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce",
    "jsonschema-specifications==2025.9.1 "
    "--hash=sha256:98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe",
    "junit-xml==1.9 --hash=sha256:ec5ca1a55aefdd76d28fcc0b135251d156c7106fa979686a4b48d62b761b4732",
    "markupsafe==3.0.4 "
    "--hash=sha256:a8e9f292fcda89b324f2f5c91d13f1424a153e40fc2756f38ee23b15835ff300",
    "multidict==7.2.1 "
    "--hash=sha256:822a7fcd33f6922b650e1b26594f09d53c5d011fe655fea7ded27b2728ce2a1b",
    "packaging==26.4 "
    "--hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2",
    "pluggy==1.7.0 --hash=sha256:7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec",
    "propcache==0.5.4 "
    "--hash=sha256:cc07876cfb079b6f6f36d21ce75784ad6c2c6b563eeac0ed26c2fa2669b85df9",
    "pygments==2.21.0 "
    "--hash=sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",
    "pyrate-limiter==3.9.0 "
    "--hash=sha256:77357840c8cf97a36d67005d4e090787043f54000c12c2b414ff65657653e378",
    "pytest==8.4.2 --hash=sha256:872f880de3fc3a5bdc88a11b39c9710c3497a547cfa9320bc3c5e62fbf272e79",
    "pytest-subtests==0.13.1 "
    "--hash=sha256:ab616a22f64cd17c1aee65f18af94dbc30c444f8683de2b30895c3778265e3bd",
    "python-dateutil==4.0.0 "
    "--hash=sha256:a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c",
    "pyyaml==6.0.4 --hash=sha256:c604dc2613c417130479cdd6e55c2faa691b6365aa82b3dafddfcecc2eaf1ac7",
    "referencing==0.37.0 "
    "--hash=sha256:381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231",
    "requests==2.34.2 "
    "--hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0",
    "rfc3339-validator==0.1.4 "
    "--hash=sha256:24f6ec1eda14ef823da9e36ec7113124b39c04d50a4d3d3a3c2859577e7791fa",
    "rfc3987==1.3.8 --hash=sha256:10702b1e51e5658843460b189b185c0366d2cf4cff716f13111b0ea9fd2dce53",
    "rpds-py==2026.9.1 "
    "--hash=sha256:eac2f5dbafd585dfe31f86a23ebf0d3ba480a9d49ebc87947267b5608d4ea0cd",
    "six==1.17.0 --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274",
    "sortedcontainers==2.4.0 "
    "--hash=sha256:a163dcaede0f1c021485e957a39245190e74249897e2ae4b2aa38595db237ee0",
    "starlette==0.52.1 "
    "--hash=sha256:0029d43eb3d273bc4f83a08720b4912ea4b071087a3b48db01b7c839f7954d74",
    "starlette-testclient==0.4.1 "
    "--hash=sha256:dcf0eb237dc47f062ef5925f98330af46f67e547cb587119c9ae78c17ae6c1d1",
    "tomli==2.5.0 --hash=sha256:7ac2027d37c3afbdf4bdd377f2676f6f1d2122a5be1f1137b49dced590b37e75",
    "tomli-w==1.2.0 --hash=sha256:188306098d013b691fcadc011abd66727d3c414c571bb01b1a174ba8c983cf90",
    "typing-extensions==4.16.0 "
    "--hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
    "tzdata==2026.6 --hash=sha256:0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec",
    "uri-template==1.3.0 "
    "--hash=sha256:a44a133ea12d44a0c0f06d7d42a52d71282e77e2f937d8abd5655b8d56fc1363",
    "urllib3==2.8.0 --hash=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3",
    "webcolors==25.10.0 "
    "--hash=sha256:032c727334856fc0b968f63daa252a1ac93d33db2f5267756623c210e57a4f1d",
    "werkzeug==3.1.9 "
    "--hash=sha256:6392e50c78460ba618e5b21f08a71f59c99ce99cdc6cf6e3dd7e6ccca8754fab",
    "yarl==1.25.1 --hash=sha256:30eec96e8a91bd588ce897c9543f6d5d8d34b28fbcba28a4dedf20ebeae9fe57",
)
_SCHEMATHESIS_REQUIREMENTS = _SCHEMATHESIS_DEPENDENCIES
_SCHEMATHESIS_TRANSITIVE_DEPENDENCIES = _SCHEMATHESIS_DEPENDENCIES
_SCHEMATHESIS_DEPS = _SCHEMATHESIS_DEPENDENCIES
SCHEMATHESIS_DEPENDENCIES = _SCHEMATHESIS_DEPENDENCIES
SCHEMATHESIS_REQUIREMENTS = _SCHEMATHESIS_DEPENDENCIES
SCHEMATHESIS_TRANSITIVE_DEPENDENCIES = _SCHEMATHESIS_DEPENDENCIES
SCHEMATHESIS_DEPS = _SCHEMATHESIS_DEPENDENCIES

_SEMGREP_DEPENDENCIES = (
    "attrs==26.1.0 --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309",
    "boltons==21.0.0 "
    "--hash=sha256:b9bb7b58b2b420bbe11a6025fdef6d3e5edc9f76a42fb467afe7ca212ef9948b",
    "bracex==3.2.4 --hash=sha256:82e9e738b63fca213c33211d30b0b1ca330896a1091736e78da2c1bcda93ab30",
    "certifi==2026.11.20 "
    "--hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
    "charset-normalizer==3.5.3 "
    "--hash=sha256:ee9de080e8d6221bbe4ba2667367b1cee0f47a53f60ffc5e431b698cd2f2b214",
    "click==8.5.1 --hash=sha256:8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37",
    "click-option-group==0.5.10 "
    "--hash=sha256:667f9dafdbe15f69c7e877e14c94175ab2e16b6a1ab4b7ffac51513ed624a8dc",
    "colorama==0.4.6 "
    "--hash=sha256:4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6",
    "defusedxml==0.7.1 "
    "--hash=sha256:a352e7e428770286cc899e2542b6cdaedb2b4953ff269a210103ec58f6198a61",
    "deprecated==3.0.1 "
    "--hash=sha256:eda314c115e8bc0fe52b90a6869e19240ac3cedb7449adfdba5981cf9ef693e1",
    "exceptiongroup==1.2.2 "
    "--hash=sha256:3111b9d131c238bec2f8f516e123e14ba243563fb135d3fe885990585aa7795b",
    "face==26.0.1 --hash=sha256:ab0a83c37c9789dce658a67a9a80eafaa113c9ec37c5a9d950ff5480542a062d",
    "glom==22.1.0 --hash=sha256:5339da206bf3532e01a83a35aca202960ea885156986d190574b779598e9e772",
    "googleapis-common-protos==1.75.0 "
    "--hash=sha256:961ed60399c457ceb0ee8f285a84c870aabc9c6a832b9d37bb281b5bebde43ed",
    "idna==3.22 --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4",
    "importlib-metadata==7.1.0 "
    "--hash=sha256:30962b96c0c223483ed6cc7280e7f0199feb01a0e40cfae4d4450fc6fab1f570",
    "jsonschema==4.26.0 "
    "--hash=sha256:d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce",
    "jsonschema-specifications==2025.9.1 "
    "--hash=sha256:98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe",
    "markdown-it-py==4.3.0 "
    "--hash=sha256:7aa1511a46c39138de78d9eba92ce47e63124d8003fc98b3a351909e04239efa",
    "mdurl==0.1.2 --hash=sha256:84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8",
    "opentelemetry-api==1.25.0 "
    "--hash=sha256:757fa1aa020a0f8fa139f8959e53dec2051cc26b832e76fa839a6d76ecefd737",
    "opentelemetry-exporter-otlp-proto-common==1.25.0 "
    "--hash=sha256:15637b7d580c2675f70246563363775b4e6de947871e01d0f4e3881d1848d693",
    "opentelemetry-exporter-otlp-proto-http==1.25.0 "
    "--hash=sha256:2eca686ee11b27acd28198b3ea5e5863a53d1266b91cda47c839d95d5e0541a6",
    "opentelemetry-instrumentation==0.46b0 "
    "--hash=sha256:89cd721b9c18c014ca848ccd11181e6b3fd3f6c7669e35d59c48dc527408c18b",
    "opentelemetry-instrumentation-requests==0.46b0 "
    "--hash=sha256:a8c2472800d8686f3f286cd524b8746b386154092e85a791ba14110d1acc9b81",
    "opentelemetry-proto==1.25.0 "
    "--hash=sha256:f07e3341c78d835d9b86665903b199893befa5e98866f63d22b00d0b7ca4972f",
    "opentelemetry-sdk==1.25.0 "
    "--hash=sha256:d97ff7ec4b351692e9d5a15af570c693b8715ad78b8aafbec5c7100fe966b4c9",
    "opentelemetry-semantic-conventions==0.46b0 "
    "--hash=sha256:6daef4ef9fa51d51855d9f8e0ccd3a1bd59e0e545abe99ac6203804e36ab3e07",
    "opentelemetry-util-http==0.46b0 "
    "--hash=sha256:8dc1949ce63caef08db84ae977fdc1848fe6dc38e6bbaad0ae3e6ecd0d451629",
    "packaging==26.4 "
    "--hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2",
    "peewee==3.19.0 --hash=sha256:de220b94766e6008c466e00ce4ba5299b9a832117d9eb36d45d0062f3cfd7417",
    "protobuf==4.25.9 "
    "--hash=sha256:438c636de8fb706a0de94a12a268ef1ae8f5ba5ae655a7671fcda5968ba3c9be",
    "pygments==2.21.0 "
    "--hash=sha256:2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",
    "referencing==0.37.0 "
    "--hash=sha256:381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231",
    "requests==2.34.2 "
    "--hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0",
    "rich==15.0.0 --hash=sha256:33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb",
    "rpds-py==2026.9.1 "
    "--hash=sha256:eac2f5dbafd585dfe31f86a23ebf0d3ba480a9d49ebc87947267b5608d4ea0cd",
    "ruamel.yaml==0.17.40 "
    "--hash=sha256:b16b6c3816dff0a93dca12acf5e70afd089fa5acb80604afd1ffa8b465b7722c",
    "setuptools==84.2.1 "
    "--hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2",
    "tomli==2.0.2 --hash=sha256:2ebe24485c53d303f690b0ec092806a085f07af5a5aa1464f3931eec36caaa38",
    "typing-extensions==4.16.0 "
    "--hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
    "urllib3==2.8.0 --hash=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3",
    "wcmatch==8.5.2 --hash=sha256:17d3ad3758f9d0b5b4dedc770b65420d4dac62e680229c287bf24c9db856a478",
    "wrapt==1.17.3 --hash=sha256:281262213373b6d5e4bb4353bc36d1ba4084e6d6b5d242863721ef2bf2c2930b",
    "zipp==4.1.2 --hash=sha256:b30cb6cd253122169c47de245ca24a86bac2a5d3802ba15bf7ba6414eb9e144d",
)
_SEMGREP_REQUIREMENTS = _SEMGREP_DEPENDENCIES
_SEMGREP_TRANSITIVE_DEPENDENCIES = _SEMGREP_DEPENDENCIES
_SEMGREP_DEPS = _SEMGREP_DEPENDENCIES
SEMGREP_DEPENDENCIES = _SEMGREP_DEPENDENCIES
SEMGREP_REQUIREMENTS = _SEMGREP_DEPENDENCIES
SEMGREP_TRANSITIVE_DEPENDENCIES = _SEMGREP_DEPENDENCIES
SEMGREP_DEPS = _SEMGREP_DEPENDENCIES

_ZAP_DEPENDENCIES = (
    "python-owasp-zap-v2.4==0.1.0 "
    "--hash=sha256:d4dc00387b0089d81683be01b8272577ad39fb47674377f65c7da0fd30b8abe9",
    "certifi==2026.11.20 "
    "--hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
    "charset-normalizer==3.5.3 "
    "--hash=sha256:ee9de080e8d6221bbe4ba2667367b1cee0f47a53f60ffc5e431b698cd2f2b214",
    "idna==3.22 --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4",
    "pyyaml==6.0.4 --hash=sha256:c604dc2613c417130479cdd6e55c2faa691b6365aa82b3dafddfcecc2eaf1ac7",
    "requests==2.34.2 "
    "--hash=sha256:2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0",
    "six==1.17.0 --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274",
    "urllib3==2.8.0 --hash=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3",
    "zaproxy==0.6.0 --hash=sha256:1a9123f4fe31605143e6cefe5adbc31af0d62bd6f86e10bdce7ec99573b74310",
)
_ZAP_REQUIREMENTS = _ZAP_DEPENDENCIES
_ZAP_TRANSITIVE_DEPENDENCIES = _ZAP_DEPENDENCIES
_ZAP_DEPS = _ZAP_DEPENDENCIES
ZAP_DEPENDENCIES = _ZAP_DEPENDENCIES
ZAP_REQUIREMENTS = _ZAP_DEPENDENCIES
ZAP_TRANSITIVE_DEPENDENCIES = _ZAP_DEPENDENCIES
ZAP_DEPS = _ZAP_DEPENDENCIES


def _make_venv(destination: Path) -> Path:
    venv = destination / "venv"
    python = shutil.which("python3") or sys.executable
    _run_checked([python, "-m", "venv", str(venv)])
    return venv


def _pip_install(venv: Path, requirement: str | Sequence[str]) -> None:
    """Install one requirement, or a pinned, hashed requirement set.

    A plain string is installed as before. A sequence is written to a
    temporary requirements file and installed with ``--require-hashes``, so
    every transitive dependency must be pinned and hashed by the caller.
    """

    python = venv / "bin" / "python"
    if isinstance(requirement, str):
        if "\n" in requirement or "--hash=" in requirement:
            requirement = [line for line in requirement.splitlines() if line.strip()] or [
                requirement.strip()
            ]
        else:
            _run_checked(
                [str(python), "-m", "pip", "install", "--no-cache-dir", "--no-deps", requirement]
            )
            return

    requirements = [str(item).strip() for item in requirement if str(item).strip()]
    if not requirements:
        return
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", delete=False, prefix="sentriqon-requirements-"
    )
    try:
        handle.write("\n".join(requirements) + "\n")
        handle.close()
        requirements_path = Path(handle.name)
        _run_checked(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--no-cache-dir",
                "--no-deps",
                "--require-hashes",
                "-r",
                str(requirements_path),
            ]
        )
    finally:
        Path(handle.name).unlink(missing_ok=True)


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
    _pip_install(venv, _SCHEMATHESIS_DEPENDENCIES)
    script = venv / "bin" / tool.entry
    if not script.is_file():
        raise RuntimeError(f"{tool.name}: venv entry point not found")
    (destination / tool.entry).symlink_to(script.relative_to(destination))


def _install_semgrep(tool: PinnedTool, archive: Path, destination: Path) -> None:
    venv = _make_venv(destination)
    _pip_install(venv, str(archive))
    _pip_install(venv, _SEMGREP_DEPENDENCIES)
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
    _pip_install(venv, _ZAP_DEPENDENCIES)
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
        "checksum: recorded hash matched by sentriqon setup install tools",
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
    if not sys.platform.startswith("linux"):
        print(
            "sentriqon setup install tools: scanner tools are Linux-only; "
            "on Windows use WSL2, on macOS use a Linux VM or container.",
            file=sys.stderr,
        )
        return 2
    parser = argparse.ArgumentParser(
        prog="sentriqon setup install tools",
        description="Install all pinned TOOLCHAIN tools with local patches.",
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
