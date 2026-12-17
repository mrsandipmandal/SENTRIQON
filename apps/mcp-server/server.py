"""Backwards-compatible entry point for the Sentriqon MCP server.

Prefer the installed package entry point ``sentriqon-mcp`` (see
``pyproject.toml``). This shim keeps ``uv run python apps/mcp-server/server.py``
working from a source checkout.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentriqon_mcp.server import *  # noqa: F401,F403
from sentriqon_mcp.server import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
