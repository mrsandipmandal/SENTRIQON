#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for the installed Python environment.

The SBOM is built from local distribution metadata only. It needs no
network access and no extra package. Use it for a release gate or an
incident record:

    uv run python scripts/generate_sbom.py --output sbom.cdx.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from importlib.metadata import Distribution, distributions
from pathlib import Path


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _component(dist: Distribution) -> dict[str, object] | None:
    name = dist.metadata.get("Name")
    version = dist.version
    if not name or not version:
        return None
    normalized = _pypi_name(name)
    component: dict[str, object] = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:pypi/{normalized}@{version}",
    }
    license_text = dist.metadata.get("License")
    if license_text and "\n" not in license_text and len(license_text) < 120:
        component["licenses"] = [{"license": {"name": license_text}}]
    return component


def build_sbom(dists: Iterable[Distribution] | None = None) -> dict[str, object]:
    """Return a CycloneDX 1.5 document for the given distributions."""
    source = distributions() if dists is None else dists
    components = [
        component for component in (_component(dist) for dist in source) if component is not None
    ]
    components.sort(key=lambda item: (str(item["name"]).lower(), str(item["version"])))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "sentriqon-sbom",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "sentriqon",
                "version": "1.0.0",
            },
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a CycloneDX 1.5 SBOM.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the SBOM to this file instead of stdout.",
    )
    args = parser.parse_args(argv)
    text = json.dumps(build_sbom(), indent=2, sort_keys=True) + "\n"
    if args.output is None:
        sys.stdout.write(text)
    else:
        args.output.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
