"""Local Agent enrollment: store a scoped API key for the local process.

Run with an admin API key (tenant_admin or security_lead):
    sentriqon agent enroll --api-base http://127.0.0.1:8000 --api-key sq_...
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG_DIR = Path.home() / ".config" / "sentriqon"
AGENT_FILE = CONFIG_DIR / "agent.env"


def _post_json(api_base: str, api_key: str, path: str, payload: dict[str, object]) -> dict:
    parts = urllib.parse.urlsplit(api_base)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("api base must be an http(s) URL")
    request = urllib.request.Request(  # noqa: S310 - operator-supplied API base
        api_base.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"X-API-Key": api_key, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
        return dict(json.loads(response.read().decode("utf-8")))


def write_agent_file(output: Path, *, api_base: str, api_key: str, tenant_id: str) -> Path:
    parent_created = not output.parent.exists()
    output.parent.mkdir(parents=True, exist_ok=True)
    if parent_created:
        os.chmod(output.parent, stat.S_IRWXU)
    lines = [
        f"SENTRIQON_API_URL={api_base.rstrip('/')}",
        f"SENTRIQON_API_KEY={api_key}",
        f"SENTRIQON_TENANT_ID={tenant_id}",
        "SENTRIQON_ENVIRONMENT=local",
    ]
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return output


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list[:1] == ["enroll"]:
        args_list = args_list[1:]
    parser = argparse.ArgumentParser(
        prog="sentriqon agent enroll", description="Enroll the Local Agent and save its key"
    )
    parser.add_argument(
        "--api-base",
        default=os.getenv("SENTRIQON_API_URL", "http://127.0.0.1:8000"),
    )
    parser.add_argument("--api-key", default=os.getenv("SENTRIQON_API_KEY", ""))
    parser.add_argument(
        "--role", default="security_analyst", choices=["security_analyst", "security_lead"]
    )
    parser.add_argument("--output", default=str(AGENT_FILE))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(args_list)

    output = Path(args.output).expanduser()
    if not args.api_key:
        print(
            "sentriqon agent enroll: an admin API key is required (--api-key or SENTRIQON_API_KEY)",
            file=sys.stderr,
        )
        return 2
    if output.exists() and not args.force:
        print(f"{output} already exists. Re-run with --force to overwrite.", file=sys.stderr)
        return 2
    try:
        result = _post_json(
            args.api_base, args.api_key, "/api/v1/tenant/agent-enroll", {"role": args.role}
        )
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        print(f"sentriqon agent enroll: HTTP {exc.code}: {body}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"sentriqon agent enroll: request failed: {exc}", file=sys.stderr)
        return 1

    write_agent_file(
        output,
        api_base=args.api_base,
        api_key=str(result["api_key"]),
        tenant_id=str(result["tenant_id"]),
    )
    print(f"tenant_id: {result['tenant_id']}")
    print(f"role:      {result['role']}")
    print(f"agent file: {output} (mode 0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
