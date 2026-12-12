#!/usr/bin/env python3
"""Execute queued scans in a worker process (never inside the API).

Examples:
    uv run python scripts/run_worker.py --once
    uv run python scripts/run_worker.py --tenant-id ten_x --scan-id scn_y
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory  # noqa: E402
from sentriqon_api.scanning.worker import run_queued, run_scan  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentriqon scan worker")
    parser.add_argument("--once", action="store_true", help="process queued scans and exit")
    parser.add_argument("--scan-id")
    parser.add_argument("--tenant-id")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    settings = load_settings()
    upgrade_head(settings.database_url)
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)

    with factory() as session:
        if args.scan_id:
            if not args.tenant_id:
                parser.error("--scan-id requires --tenant-id")
            scan = run_scan(
                session, tenant_id=args.tenant_id, scan_id=args.scan_id, actor="worker-cli"
            )
            session.commit()
            print(f"{scan.id} {scan.status} error={scan.error}")
        elif args.once:
            processed = run_queued(session, limit=args.limit, actor="worker-cli")
            session.commit()
            for scan in processed:
                print(f"{scan.id} {scan.status}")
            if not processed:
                print("no queued scans")
        else:
            parser.error("choose --once or --scan-id")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
