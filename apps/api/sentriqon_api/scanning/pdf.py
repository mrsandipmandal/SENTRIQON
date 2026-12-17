"""PDF report rendering (Phase 9 report formats; ADR-0019).

The PDF is generated in the control plane from the same stored document
the other formats use. It uses the PDF built-in Helvetica font, so it
needs no renderer binary and no font file. Non-ASCII characters become
``?`` instead of crashing; the authoritative formats remain json/html.

The renderer writes only what the document already proves. It adds no
finding, no scope expansion, and no new claim of coverage.
"""

from __future__ import annotations

import zlib
from typing import Any


def _escape(text: str) -> str:
    out = []
    for ch in text:
        if ch in "()\\":
            out.append("\\" + ch)
        elif ord(ch) < 32 or ord(ch) == 127 or ord(ch) > 127:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if len(candidate) <= width:
            current = candidate
        else:
            lines.append(current)
            current = word[:width]
    if current:
        lines.append(current)
    return lines


def render_pdf(document: dict[str, Any]) -> bytes:
    """Render the stored report document as a minimal PDF 1.4 file."""
    scan = document.get("scan", {}) or {}
    target = document.get("target", {}) or {}
    summary = document.get("summary", {}) or {}
    lines: list[tuple[int, str]] = []

    def add(size: int, text: str) -> None:
        for wrapped in _wrap(str(text)[:600], 92):
            lines.append((size, wrapped))

    def gap() -> None:
        lines.append((6, ""))

    add(16, "Sentriqon Security Assessment")
    add(11, f"Target: {target.get('value', '')} ({target.get('kind', '')})")
    add(11, f"Scan: {scan.get('id', '')}  Status: {scan.get('status', '')}")
    add(11, f"Profile: {scan.get('profile', '')}  Environment: {scan.get('environment', '')}")
    gap()
    add(13, "Summary")
    add(11, f"Total findings: {summary.get('total', 0)}")
    for level, count in sorted((summary.get("by_severity") or {}).items()):
        add(11, f"{level}: {count}")
    gap()
    add(13, "Findings")
    findings = document.get("findings") or []
    if not findings:
        add(11, "No findings")
    for finding in findings:
        add(11, f"[{str(finding.get('severity', '')).upper()}] {finding.get('title', '')}")
        add(10, f"Location: {finding.get('affected_location', '')}")
        add(
            10,
            f"Category: {finding.get('category', '')}  Confidence: {finding.get('confidence', '')}",
        )
        desc = str(finding.get("description", "") or "")
        if desc:
            add(10, desc)
        gap()
    add(13, "Scope")
    scope = document.get("scope", {}) or {}
    add(11, f"Hosts: {', '.join(scope.get('hosts') or [])}")
    if scope.get("url_prefixes"):
        add(11, f"URL prefixes: {', '.join(scope.get('url_prefixes') or [])}")
    if scope.get("ports"):
        add(11, f"Ports: {', '.join(str(p) for p in scope.get('ports') or [])}")
    if scope.get("exclusions"):
        add(11, f"Exclusions: {', '.join(scope.get('exclusions') or [])}")
    if scope.get("allowed_test_categories"):
        add(
            11,
            f"Allowed test categories: {', '.join(scope.get('allowed_test_categories') or [])}",
        )
    gap()
    tools = document.get("tools") or []
    add(13, "Tools and versions")
    if not tools:
        add(11, "No tool runs recorded")
    for tool in tools:
        add(
            10,
            f"{tool.get('plugin_id', '')} {tool.get('version', '')} "
            f"ruleset {tool.get('ruleset_version', '')} status {tool.get('status', '')}",
        )
    gap()
    methodology = document.get("methodology", {}) or {}
    add(13, "Methodology")
    if methodology.get("approach"):
        add(10, str(methodology.get("approach")))
    add(10, f"Test categories: {', '.join(methodology.get('test_categories') or []) or 'none'}")
    gap()
    add(13, "Coverage gaps")
    gaps = (document.get("coverage", {}) or {}).get("gaps") or []
    if not gaps:
        add(11, "No gaps recorded")
    for item in gaps:
        add(10, str(item))
    gap()
    add(13, "Limitations")
    for item in methodology.get("limitations") or []:
        add(10, str(item))
    add(10, str(document.get("disclaimer", "")))

    return _build_pdf(lines)


def render_invoice_pdf(document: dict[str, Any]) -> bytes:
    """Render an invoice ledger document as a minimal PDF 1.4 file.

    Amounts are integer minor units of the stated currency. The document
    records the ledger only: Sentriqon charges no card and moves no money.
    """
    lines: list[tuple[int, str]] = []

    def add(size: int, text: str) -> None:
        for wrapped in _wrap(str(text)[:600], 92):
            lines.append((size, wrapped))

    add(16, "Sentriqon Invoice")
    add(11, f"Invoice: {document.get('id', '')}  Period: {document.get('period_key', '')}")
    add(11, f"Tenant: {document.get('tenant_name', '')} ({document.get('tenant_id', '')})")
    add(11, f"Status: {document.get('status', '')}  Currency: {document.get('currency', '')}")
    add(11, f"Unit: {document.get('unit', '')}  Quantity: {document.get('quantity', 0)}")
    add(11, f"Unit price (minor units): {document.get('unit_price_minor', 0)}")
    add(11, f"Amount (minor units): {document.get('amount_minor', 0)}")
    add(11, f"Paid (minor units): {document.get('paid_minor', 0)}")
    add(11, f"Balance (minor units): {document.get('balance_minor', 0)}")
    add(11, f"Period: {document.get('period_start', '')} .. {document.get('period_end', '')}")
    add(11, f"Paid at: {document.get('paid_at') or 'not paid'}")
    lines.append((6, ""))
    add(
        10,
        "Amounts are integer minor units of the stated currency. This document "
        "records the billing ledger only. Sentriqon charges no card and moves "
        "no money.",
    )
    return _build_pdf(lines)


def _build_pdf(lines: list[tuple[int, str]]) -> bytes:
    y_top, y_bottom = 794, 48
    pages: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    y = y_top
    for size, text in lines:
        needed = max(14, size + 4)
        if y - needed < y_bottom:
            pages.append(current)
            current = []
            y = y_top
        current.append((size, text))
        y -= needed
    pages.append(current)

    streams: list[bytes] = []
    for page_lines in pages:
        y_cursor = y_top
        ops: list[str] = []
        for size, text in page_lines:
            needed = max(14, size + 4)
            y_cursor -= needed
            if text:
                ops.append(f"BT /F1 {size} Tf 1 0 0 1 48 {y_cursor} Tm ({_escape(text)}) Tj ET")
        streams.append(zlib.compress(("\n".join(ops) + "\n").encode("ascii")))

    # Objects: 1 catalog, 2 pages, 3 font, then page/content pairs from 4.
    page_objs = [4 + 2 * i for i in range(len(pages))]
    content_objs = [5 + 2 * i for i in range(len(pages))]
    bodies: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: (
            f"<< /Type /Pages /Kids [{' '.join(f'{n} 0 R' for n in page_objs)}] "
            f"/Count {len(pages)} >>"
        ).encode("ascii"),
        3: (
            b"<< /Type /Font /Subtype /Type1 /Name /F1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>"
        ),
    }
    for idx, page_obj in enumerate(page_objs):
        bodies[page_obj] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Contents {content_objs[idx]} 0 R "
            f"/Resources << /Font << /F1 3 0 R >> >> >>"
        ).encode("ascii")
        stream = streams[idx]
        bodies[content_objs[idx]] = (
            f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream"
        )

    max_obj = max(bodies)
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for number in range(1, max_obj + 1):
        offsets[number] = len(out)
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(bodies[number])
        out.extend(b"\nendobj\n")
    xref_pos = len(out)
    out.extend(f"xref\n0 {max_obj + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for number in range(1, max_obj + 1):
        out.extend(f"{offsets[number]:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {max_obj + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
