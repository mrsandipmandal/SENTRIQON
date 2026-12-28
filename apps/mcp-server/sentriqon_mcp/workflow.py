"""Small REST client commands for the main Sentriqon workflow.

These commands call the same REST API and gate. They add no authority:
every request uses the supplied API key, and scans still need an approved
plan and approval.

Environment:
    SENTRIQON_API_URL  API base (default http://127.0.0.1:8000)
    SENTRIQON_API_KEY  API key (required)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any


def _request(
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
) -> tuple[int, bytes]:
    api_base = os.getenv("SENTRIQON_API_URL", "http://127.0.0.1:8000").rstrip("/")
    parts = urllib.parse.urlsplit(api_base)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise RuntimeError("SENTRIQON_API_URL must be an http(s) URL")
    api_key = os.getenv("SENTRIQON_API_KEY", "")
    if not api_key:
        raise RuntimeError("SENTRIQON_API_KEY is required")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-API-Key": api_key, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(  # noqa: S310 - operator-supplied API base
        api_base + path, data=data, method=method, headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _print_json(raw: bytes) -> None:
    print(json.dumps(json.loads(raw.decode("utf-8")), indent=2, sort_keys=True))


def _findings_list(args: argparse.Namespace) -> int:
    query: dict[str, str] = {}
    if args.scan_id:
        query["scan_id"] = args.scan_id
    if args.severity:
        query["severity"] = args.severity
    suffix = "?" + urllib.parse.urlencode(query) if query else ""
    status, raw = _request("GET", f"/api/v1/findings{suffix}")
    if status >= 400:
        print(raw.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    _print_json(raw)
    return 0


def _scans_status(args: argparse.Namespace) -> int:
    status_code, raw = _request("GET", f"/api/v1/scans/{urllib.parse.quote(args.scan_id)}")
    if status_code >= 400:
        print(raw.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    _print_json(raw)
    return 0


def _scan_start(args: argparse.Namespace) -> int:
    key = args.idempotency_key or f"cli-{uuid.uuid4()}"
    status, raw = _request(
        "POST",
        "/api/v1/scans",
        body={
            "plan_id": args.plan_id,
            "approval_id": args.approval_id,
            "idempotency_key": key,
        },
    )
    if status >= 400:
        print(raw.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    _print_json(raw)
    return 0


def _report(args: argparse.Namespace) -> int:
    status, raw = _request(
        "POST",
        "/api/v1/reports",
        body={"scan_id": args.scan_id, "format": args.format},
    )
    if status >= 400:
        print(raw.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    report_id = json.loads(raw.decode("utf-8"))["id"]
    status, content = _request("GET", f"/api/v1/reports/{urllib.parse.quote(str(report_id))}")
    if status >= 400:
        print(content.decode("utf-8", errors="replace"), file=sys.stderr)
        return 1
    if args.output:
        with open(args.output, "wb") as handle:
            handle.write(content)
        print(f"report: {args.output}")
    else:
        sys.stdout.buffer.write(content)
        sys.stdout.buffer.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentriqon", add_help=True)
    sub = parser.add_subparsers(dest="group", required=True)

    findings = sub.add_parser("findings", help="Finding commands")
    findings_sub = findings.add_subparsers(dest="action", required=True)
    fl = findings_sub.add_parser("list", help="List findings")
    fl.add_argument("--scan-id")
    fl.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    fl.set_defaults(func=_findings_list)

    scans = sub.add_parser("scans", help="Scan commands")
    scans_sub = scans.add_subparsers(dest="action", required=True)
    ss = scans_sub.add_parser("status", help="Show one scan")
    ss.add_argument("scan_id")
    ss.set_defaults(func=_scans_status)

    scan = sub.add_parser("scan", help="Scan commands")
    scan_sub = scan.add_subparsers(dest="action", required=True)
    start = scan_sub.add_parser("start", help="Queue a scan from an approved plan")
    start.add_argument("--plan-id", required=True)
    start.add_argument("--approval-id", required=True)
    start.add_argument("--idempotency-key")
    start.set_defaults(func=_scan_start)

    report = sub.add_parser("report", help="Generate and download a scan report")
    report.add_argument("scan_id")
    report.add_argument(
        "--format",
        default="json",
        choices=["json", "html", "sarif", "csv", "pdf"],
    )
    report.add_argument("--output", help="Write the report to this file")
    report.set_defaults(func=_report)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except RuntimeError as exc:
        print(f"sentriqon: {exc}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"sentriqon: request failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
