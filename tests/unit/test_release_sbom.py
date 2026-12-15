"""Release SBOM generator (spec §26)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType


def _load_script() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "scripts" / "generate_sbom.py"
    spec = importlib.util.spec_from_file_location("generate_sbom", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sbom_is_cyclonedx_with_sorted_components() -> None:
    module = _load_script()
    document = module.build_sbom()
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    components = document["components"]
    assert isinstance(components, list) and components
    names = [str(item["name"]).lower() for item in components]
    assert names == sorted(names)
    for item in components:
        assert item["type"] == "library"
        assert item["name"] and item["version"]
        assert item["purl"].startswith("pkg:pypi/")  # type: ignore[union-attr]
