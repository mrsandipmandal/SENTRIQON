#!/usr/bin/env python3
"""Run the packaged pinned tool installer from a source checkout.

Equivalent to the ``sentriqon setup install tools`` command.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    import sentriqon_mcp  # noqa: F401
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "apps" / "mcp-server"))

from sentriqon_mcp.install_tools import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
