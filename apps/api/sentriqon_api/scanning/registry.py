"""Adapter registry. Adding a scanner means registering an adapter here."""

from __future__ import annotations

from sentriqon_api.scanning.adapters.api_inventory import ApiInventoryAdapter
from sentriqon_api.scanning.adapters.availability import AvailabilityAdapter
from sentriqon_api.scanning.adapters.checkov_scan import CheckovAdapter
from sentriqon_api.scanning.adapters.desktop_static import DesktopStaticAdapter
from sentriqon_api.scanning.adapters.ffuf_scan import FfufAdapter
from sentriqon_api.scanning.adapters.gobuster_scan import GobusterAdapter
from sentriqon_api.scanning.adapters.httpx_scan import HttpxAdapter
from sentriqon_api.scanning.adapters.katana_scan import KatanaAdapter
from sentriqon_api.scanning.adapters.mobile_static import MobileStaticAdapter
from sentriqon_api.scanning.adapters.mock_lab import MockLabAdapter
from sentriqon_api.scanning.adapters.naabu_scan import NaabuAdapter
from sentriqon_api.scanning.adapters.network_inventory import NetworkInventoryAdapter
from sentriqon_api.scanning.adapters.nikto_scan import NiktoAdapter
from sentriqon_api.scanning.adapters.nmap_scan import NmapAdapter
from sentriqon_api.scanning.adapters.nuclei import NucleiAdapter
from sentriqon_api.scanning.adapters.schemathesis import SchemathesisAdapter
from sentriqon_api.scanning.adapters.semgrep_scan import SemgrepAdapter
from sentriqon_api.scanning.adapters.subfinder import SubfinderAdapter
from sentriqon_api.scanning.adapters.supply_chain_static import SupplyChainStaticAdapter
from sentriqon_api.scanning.adapters.threat_intel_static import ThreatIntelStaticAdapter
from sentriqon_api.scanning.adapters.tls import TlsAdapter
from sentriqon_api.scanning.adapters.trivy_scan import TrivyAdapter
from sentriqon_api.scanning.adapters.websocket import WebSocketAdapter
from sentriqon_api.scanning.adapters.whatweb_scan import WhatwebAdapter
from sentriqon_api.scanning.adapters.zap import ZapAdapter
from sentriqon_api.scanning.contracts import ScannerAdapter

_ADAPTERS: dict[str, ScannerAdapter] = {
    adapter.plugin_id: adapter
    for adapter in (
        MockLabAdapter(),
        ZapAdapter(),
        NucleiAdapter(),
        TlsAdapter(),
        ApiInventoryAdapter(),
        SchemathesisAdapter(),
        WebSocketAdapter(),
        MobileStaticAdapter(),
        DesktopStaticAdapter(),
        NetworkInventoryAdapter(),
        NmapAdapter(),
        NaabuAdapter(),
        SubfinderAdapter(),
        HttpxAdapter(),
        KatanaAdapter(),
        NiktoAdapter(),
        WhatwebAdapter(),
        FfufAdapter(),
        GobusterAdapter(),
        AvailabilityAdapter(),
        SupplyChainStaticAdapter(),
        TrivyAdapter(),
        CheckovAdapter(),
        SemgrepAdapter(),
        ThreatIntelStaticAdapter(),
    )
}

# Default web profile set. "mock-lab" is lab-only and never a production default.
DEFAULT_WEB_ADAPTERS: tuple[str, ...] = ("zap", "nuclei", "tls")
# API profile: inventory analysis always runs; active schema testing needs the tool.
DEFAULT_API_ADAPTERS: tuple[str, ...] = ("api-inventory", "schemathesis", "websocket")
# Mobile artifacts: static analysis only in this phase (no device adapter).
DEFAULT_MOBILE_ADAPTERS: tuple[str, ...] = ("mobile-static",)
# Desktop artifacts: static PE/Mach-O/package analysis only (no VM runner yet).
DEFAULT_DESKTOP_ADAPTERS: tuple[str, ...] = ("desktop-static",)
# Network scope: static declared-scope inventory by default; nmap needs the
# binary. Availability load runs only on the availability_controlled profile.
DEFAULT_NETWORK_ADAPTERS: tuple[str, ...] = ("network-inventory", "nmap")
DEFAULT_AVAILABILITY_ADAPTERS: tuple[str, ...] = ("availability",)
# Supply chain: offline static analysis by default; external tools need binaries.
DEFAULT_SUPPLY_CHAIN_ADAPTERS: tuple[str, ...] = ("supply-chain-static",)
# Intelligence: saved-record context only; no live feed or model call in this phase.
DEFAULT_INTELLIGENCE_ADAPTERS: tuple[str, ...] = ("threat-intel-static",)


class UnknownAdapter(KeyError):
    pass


def get_adapter(plugin_id: str) -> ScannerAdapter:
    try:
        return _ADAPTERS[plugin_id]
    except KeyError as exc:
        raise UnknownAdapter(f"unknown adapter: {plugin_id}") from exc


def list_adapters() -> list[ScannerAdapter]:
    return list(_ADAPTERS.values())
