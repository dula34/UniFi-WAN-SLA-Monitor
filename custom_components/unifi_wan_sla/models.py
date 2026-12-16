"""Normalized data models for the UniFi WAN SLA Monitor integration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class SlaProbe:
    """A single SLA verification server (ping / DNS / HTTP probe)."""

    key: str
    name: str
    probe_type: str
    target: str
    latency_ms: float | None = None
    availability: float | None = None
    status: str | None = None
    source: str | None = None


@dataclass(slots=True)
class WanData:
    """Normalized metrics of one WAN interface."""

    key: str  # wan1, wan2, ...
    label: str  # WAN1, WAN2, ...
    network_group: str  # WAN, WAN2, ... (UniFi internal name)
    network_name: str | None = None
    status: str | None = None
    health: str | None = None
    isp: str | None = None
    interface: str | None = None
    port: str | None = None
    ipv4: str | None = None
    ipv6: list[str] = field(default_factory=list)
    latency_ms: float | None = None
    packet_loss: float | None = None
    uptime_24h: float | None = None
    download_kbps: float | None = None
    upload_kbps: float | None = None
    peak_download_pct: float | None = None
    peak_upload_pct: float | None = None
    peak_download_kbps: float | None = None
    peak_upload_kbps: float | None = None
    speed_mbps: int | None = None
    full_duplex: bool | None = None
    capacity_download_kbps: float | None = None
    capacity_upload_kbps: float | None = None
    sla_status: str | None = None
    load_balancing: dict[str, Any] = field(default_factory=dict)
    # latest SLA evaluation flags + downtime summary from v2 wan_history
    sla_details: dict[str, Any] = field(default_factory=dict)
    probes: dict[str, SlaProbe] = field(default_factory=dict)
    # field name -> where the value came from (stat/device, v2, derived, observed)
    sources: dict[str, str] = field(default_factory=dict)

    @property
    def link_speed(self) -> str | None:
        """Human readable link speed similar to the UniFi UI."""
        if not self.speed_mbps:
            return None
        if self.speed_mbps >= 1000:
            return f"{self.speed_mbps / 1000:g} GbE"
        return f"{self.speed_mbps} Mbps"

    @property
    def duplex(self) -> str | None:
        """Duplex label similar to the UniFi UI."""
        if self.full_duplex is None:
            return None
        return "Full Duplex" if self.full_duplex else "Half Duplex"


@dataclass(slots=True)
class GatewayInfo:
    """Basic information about the UniFi gateway."""

    name: str
    model: str | None = None
    mac: str | None = None
    version: str | None = None
    ip: str | None = None


@dataclass(slots=True)
class UnifiWanSlaData:
    """Coordinator payload."""

    gateway: GatewayInfo | None
    wans: dict[str, WanData]
    raw: dict[str, Any] = field(default_factory=dict)
    endpoint_errors: dict[str, str] = field(default_factory=dict)
