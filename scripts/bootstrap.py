#!/usr/bin/env python3
"""Create a tenant + admin credential for local development.

Usage:
    uv run python scripts/bootstrap.py --tenant Acme --slug acme \
        --email admin@example.com --name "Acme Admin"

Prints the API key once. Store it in a secret manager; it cannot be recovered.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "api"))

from sentriqon_api.config import load_settings  # noqa: E402
from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory  # noqa: E402
from sentriqon_api.services.identity import bootstrap_admin  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap a Sentriqon tenant")
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument(
        "--role",
        default="tenant_admin",
        choices=["tenant_admin", "security_lead", "security_analyst", "auditor"],
        help="role for the bootstrap credential",
    )
    args = parser.parse_args()

    settings = load_settings()
    upgrade_head(settings.database_url)
    engine = make_engine(settings.database_url)
    factory = make_session_factory(engine)
    with factory() as session:
        tenant, api_key = bootstrap_admin(
            session,
            tenant_name=args.tenant,
            slug=args.slug,
            email=args.email,
            display_name=args.name,
            role=args.role,
        )
        session.commit()
        print(f"tenant_id: {tenant.id}")
        print(f"api_key:   {api_key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
