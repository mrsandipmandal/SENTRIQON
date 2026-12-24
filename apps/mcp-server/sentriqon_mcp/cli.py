"""Single ``sentriqon`` command with space-separated subcommands.

Usage:
    sentriqon setup --tenant Acme --slug acme --email admin@acme.test --name "Acme Admin"
    sentriqon setup install tools [--tools-dir DIR] [--tool NAME] [--force]
    sentriqon mcp
    sentriqon mcp setup [--yes] [--dry-run] [--list]
    sentriqon update
    sentriqon -v
"""

from __future__ import annotations

import sys

HELP = """usage: sentriqon <command> [options]

commands:
  setup                  Create the database, run migrations, bootstrap a tenant
  setup install tools    Install the pinned external scanner tools
  mcp                    Start the stdio MCP server
  mcp setup              Register the MCP server in installed MCP clients
  update                 Apply pending database migrations after an upgrade
  -v, --version          Show the Sentriqon version
"""


def main(argv: list[str] | None = None) -> int:
    from . import __version__

    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(HELP, end="")
        return 0
    if args[0] in ("-v", "--version"):
        print(f"sentriqon {__version__}")
        return 0

    head, rest = args[0], args[1:]
    if head == "setup":
        if rest[:2] == ["install", "tools"]:
            from . import install_tools

            return install_tools.main(rest[2:])
        if rest[:1] == ["install"]:
            print("usage: sentriqon setup install tools [options]", file=sys.stderr)
            return 2
        from . import setup

        return setup.main(rest)
    if head == "mcp":
        if rest[:1] == ["setup"]:
            from . import mcp_setup

            return mcp_setup.main(rest[1:])
        from . import server

        return server.main(rest)
    if head == "update":
        from . import update

        return update.main()

    print(f"sentriqon: unknown command: {head}\n", file=sys.stderr)
    print(HELP, end="", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
