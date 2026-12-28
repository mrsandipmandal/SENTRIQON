#!/usr/bin/env python3
"""Local Agent: the full process on the owner's machine (ADR-0020).

The owner decision for Local Agent scope was "the whole process": this
launcher starts the whole worker process locally (API dependencies plus
the worker loop), not a scanner-only shim. It binds the API to
loopback only and defaults to ``SENTRIQON_ENVIRONMENT=local``. It
changes no scan gate, no egress guard, and no loopback refusal: a
production-shaped deployment still refuses loopback targets exactly as
before. Local deployment is an explicit operator opt-in.

Examples:
    uv run python scripts/local_agent.py --once
    uv run python scripts/local_agent.py --serve
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory  # noqa: E402

AGENT_ENV_FILE = Path.home() / ".config" / "sentriqon" / "agent.env"


def _load_agent_env() -> None:
    """Load ``sentriqon agent enroll`` values without overriding real env vars."""
    path = Path(os.getenv("SENTRIQON_AGENT_ENV", str(AGENT_ENV_FILE)))
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon local agent (whole process)")
    parser.add_argument("--once", action="store_true", help="drain queued scans once and exit")
    parser.add_argument("--serve", action="store_true", help="run the API on loopback")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not args.once and not args.serve:
        parser.error("choose --once or --serve")

    _load_agent_env()
    os.environ.setdefault("SENTRIQON_ENVIRONMENT", "local")
    settings = load_settings()
    upgrade_head(settings.database_url)
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)

    if args.once:
        from sentriqon_api.scanning.worker import run_queued

        with factory() as session:
            processed = run_queued(session, limit=args.limit, actor="local-agent")
            session.commit()
            for scan in processed:
                print(f"{scan.id} {scan.status}")
            if not processed:
                print("no queued scans")
        return 0

    import uvicorn

    from sentriqon_api.main import create_app

    app = create_app(session_factory=factory)
    uvicorn.run(app, host="127.0.0.1", port=8000)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
