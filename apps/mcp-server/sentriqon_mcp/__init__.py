"""Sentriqon MCP server package."""

from __future__ import annotations

import importlib.metadata

try:
    __version__ = importlib.metadata.version("sentriqon")
except importlib.metadata.PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = ["__version__"]
