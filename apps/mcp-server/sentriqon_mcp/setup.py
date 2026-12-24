"""One-command setup for a local Sentriqon install.

Run after ``uv tool install .`` (or ``pipx install .``):

    sentriqon setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"

It creates the database, runs migrations, bootstraps a tenant + admin
credential, and writes a config file (mode 0600) so ``sentriqon mcp`` can
run without any environment variables.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path

# Make sentriqon_api importable when run from a source checkout.
try:
    import sentriqon_api  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

import importlib.metadata

from sentriqon_api.db.migrate import upgrade_head  # noqa: E402
from sentriqon_api.db.session import make_engine, make_session_factory  # noqa: E402
from sentriqon_api.services.identity import bootstrap_admin  # noqa: E402

try:
    _VERSION = importlib.metadata.version("sentriqon")
except importlib.metadata.PackageNotFoundError:
    _VERSION = "0.1.1"

CONFIG_DIR = Path.home() / ".config" / "sentriqon"
CONFIG_FILE = CONFIG_DIR / ".env"
DEFAULT_DB = Path.home() / ".local" / "share" / "sentriqon" / "sentriqon.db"
DEFAULT_ARTIFACTS = Path.home() / ".local" / "share" / "sentriqon" / "artifacts"


def _secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, stat.S_IRWXU)


def _write_config(db_url: str, artifacts_dir: Path, tenant_id: str) -> None:
    _secure_dir(CONFIG_DIR)
    lines = [
        f"SENTRIQON_DATABASE_URL={db_url}",
        f"SENTRIQON_ARTIFACT_DIR={artifacts_dir}",
        f"SENTRIQON_TENANT_ID={tenant_id}",
    ]
    CONFIG_FILE.write_text("\n".join(lines) + "\n")
    os.chmod(CONFIG_FILE, stat.S_IRUSR | stat.S_IWUSR)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentriqon setup", description="Bootstrap a Sentriqon install"
    )
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument(
        "--role",
        default="security_lead",
        choices=["tenant_admin", "security_lead", "security_analyst", "auditor"],
    )
    parser.add_argument("--db", default=str(DEFAULT_DB))
    parser.add_argument("--artifacts", default=str(DEFAULT_ARTIFACTS))
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--no-mcp",
        action="store_true",
        help="Do not offer to register the MCP server in installed clients.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"sentriqon setup {_VERSION}")
    args = parser.parse_args(argv)

    if CONFIG_FILE.exists() and not args.force:
        raise SystemExit(f"{CONFIG_FILE} already exists. Re-run with --force to overwrite.")

    db_path = Path(args.db).expanduser()
    artifacts_dir = Path(args.artifacts).expanduser()
    _secure_dir(db_path.parent)
    _secure_dir(artifacts_dir)

    db_url = f"sqlite:///{db_path}"
    upgrade_head(db_url)
    engine = make_engine(db_url)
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
        tenant_id = tenant.id

    _write_config(db_url, artifacts_dir, tenant_id)

    print(f"tenant_id: {tenant_id}")
    print(f"api_key:   {api_key}")
    print(f"config:    {CONFIG_FILE} (mode 0600)")
    print("")
    print("Run the MCP server with:")
    print("  sentriqon mcp")

    if not args.no_mcp and sys.stdin.isatty():
        from . import mcp_setup

        print("")
        mcp_setup.run_setup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
