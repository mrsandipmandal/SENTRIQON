"""Shared bounded-run helpers for the recon network adapters.

Every adapter that uses this module runs the same fixed path: guard-check
targets first, then one sandboxed process with ``--share-net`` that can
only reach the target through the one-shot loopback ``ScopedProxy``.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from sentriqon_api.config import load_settings
from sentriqon_api.scanning.contracts import JobSpec, RawFinding, ScannerAdapter
from sentriqon_api.scanning.egress import EgressDenied, EgressGuard
from sentriqon_api.scanning.proxy import ScopedProxy
from sentriqon_api.scanning.sandbox import run_sandboxed
from sentriqon_api.scanning.toolchain import require_binary, toolchain_status


def require_tool(plugin_id: str, missing: str) -> str:
    """Resolve the pinned binary or raise ``AdapterUnavailable``."""
    found_binary, found_version = toolchain_status(plugin_id)
    return require_binary(
        plugin_id,
        missing,
        binary=found_binary,
        installed=found_version,
    )


def target_urls(job: JobSpec, label: str) -> list[str]:
    """Approved URL prefixes (or ``https://<host>/``), deduplicated."""
    if not job.url_prefixes and not job.hosts:
        raise ValueError(f"{label} requires at least one in-scope URL or host")
    urls = list(job.url_prefixes) or [f"https://{host}/" for host in job.hosts]
    return list(dict.fromkeys(urls))


def checked_urls(job: JobSpec, guard: EgressGuard, label: str) -> list[str]:
    """Return the approved targets after every one passes the guard."""
    if job.max_requests_per_second < 1:
        raise ValueError("max_requests_per_second must be >= 1")
    urls = target_urls(job, label)
    for url in urls:
        guard.check_url(url)
    return urls


def in_scope(guard: EgressGuard, url: str) -> bool:
    """True when the guard accepts the URL. Never raises."""
    try:
        guard.check_url(url)
    except EgressDenied:
        return False
    return True


def redirect_target_url(base_url: str, redirect: object) -> str | None:
    """Resolve a redirect target against ``base_url``; None when empty."""
    target = str(redirect or "").strip()
    if not target:
        return None
    return urljoin(base_url, target)


#: Common redirect-target field names across recon/discovery tools.
_REDIRECT_FIELDS = (
    "redirectlocation",
    "redirect_location",
    "redirect",
    "redirect_url",
    "redirectUrl",
    "redirected_to",
    "redirectedTo",
    "final_url",
    "finalUrl",
    "location",
)


def redirect_value(entry: object) -> object | None:
    """Return the first non-empty redirect target found in ``entry``."""
    getter = getattr(entry, "get", None)
    if getter is None:
        return None
    for field in _REDIRECT_FIELDS:
        value = getter(field, None)
        if value not in (None, ""):
            return value  # type: ignore[no-any-return]
    return None


def redirect_in_scope(guard: EgressGuard, base_url: str, redirect: object) -> bool:
    """True when a redirect target passes ``check_redirect``. Empty is True."""
    target = redirect_target_url(base_url, redirect)
    if target is None:
        return True
    try:
        guard.check_redirect(target)
    except EgressDenied:
        return False
    return True


def load_json(text: str) -> Any:
    """Parse one JSON document; return None on empty or invalid text."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def iter_json_lines(text: str) -> Iterator[dict[str, Any]]:
    """Yield dict objects from JSONL; skip blank and invalid lines."""
    for line in text.splitlines():
        item = load_json(line)
        if isinstance(item, dict):
            yield item


def run_report(
    adapter: ScannerAdapter,
    job: JobSpec,
    guard: EgressGuard,
    report_name: str,
    build_argv: Callable[[str, str], list[str]],
    parse: Callable[[str], list[RawFinding]],
    *,
    stdin_text: str | None = None,
    use_socks: bool = False,
    input_path: Path | None = None,
    tool_dir: bool = False,
    ok_codes: tuple[int, ...] = (0,),
) -> list[RawFinding]:
    """Run one sandboxed tool through the scoped proxy and parse its report."""
    with tempfile.TemporaryDirectory(prefix=f"{adapter.plugin_id}-") as tmp:
        tmp_path = Path(tmp)
        report_path = str(tmp_path / report_name)
        with ScopedProxy(guard) as proxy:
            proxy_url = proxy.socks_url if use_socks else proxy.url
            argv = build_argv(report_path, proxy_url)
            result = run_sandboxed(
                argv,
                tool_path=Path(argv[0]),
                work_dir=tmp_path,
                input_path=input_path,
                timeout=job.max_duration_seconds,
                allow_unsandboxed=not load_settings().sandbox_binary_tools,
                allow_network=True,
                stdin_text=stdin_text,
                tool_dir=tool_dir,
            )
        if result.returncode not in ok_codes:
            raise RuntimeError(f"tool exited {result.returncode}: {result.stderr[:500]}")
        report = Path(report_path)
        if not report.is_file():
            raise RuntimeError(f"tool wrote no report: {result.stderr[:500]}")
        text = report.read_text(encoding="utf-8", errors="replace")
    return parse(text)
