"""Defensive normalization of UniFi Network payloads into WAN / SLA models.

UniFi Network renames and moves fields between releases, so every value is
looked up through alias lists and from several payloads, in priority order:

1. ``stat/device`` gateway record (``wanN``, ``uptime_stats``, ``active_geo_info``)
2. v2 ``wan/load-balancing`` and ``aggregated-dashboard`` entries that can be
   matched to a WAN (by network group, interface name or label)
3. ``rest/networkconf`` (ISP capacity, WAN network name)
4. derived values (from verification servers) and locally observed peaks

This module has no Home Assistant dependency so it can be unit tested alone.
If UniFi returns a schema this module does not understand, download the
integration diagnostics: they contain every raw payload plus a key summary.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable, Iterator
from statistics import mean
from typing import Any

from .const import (
    HEALTH_DEGRADED,
    HEALTH_HEALTHY,
    PEAK_WINDOW_SECONDS,
    PROBE_DEGRADED_AVAILABILITY,
    RAW_DASHBOARD,
    RAW_DEVICES,
    RAW_HEALTH,
    RAW_LOAD_BALANCING,
    RAW_NETWORKCONF,
    SLA_FAILING,
    SLA_FALLBACK_MIN_AVAILABILITY,
    SLA_PASSING,
    STATUS_DEGRADED,
    STATUS_OFFLINE,
    STATUS_ONLINE,
)
from .models import GatewayInfo, SlaProbe, UnifiWanSlaData, WanData

MAX_WANS = 4
GATEWAY_TYPES = {"udm", "ugw", "uxg", "ucg", "udr", "uxgpro"}

SRC_DEVICE = "stat/device"
SRC_V2 = "v2"
SRC_NETWORKCONF = "rest/networkconf"
SRC_HEALTH = "stat/health"
SRC_DERIVED = "derived"
SRC_OBSERVED = "observed"

ALIASES: dict[str, tuple[str, ...]] = {
    "status": ("connection_status", "connectionStatus", "wan_status", "status", "state"),
    "health": ("connection_health", "connectionHealth", "health_status", "health"),
    "latency": (
        "latency_ms",
        "latencyMs",
        "latency_average",
        "latencyAverage",
        "avg_latency",
        "average_latency",
        "latency",
    ),
    "packet_loss": (
        "packet_loss",
        "packetLoss",
        "packet_loss_pct",
        "packet_loss_percent",
        "packetLossPercent",
        "loss",
    ),
    "uptime": (
        "uptime_24h",
        "uptime24h",
        "internet_uptime",
        "internetUptime",
        "uptime_percentage",
        "uptimePercentage",
        "availability",
    ),
    "sla": ("sla_status", "slaStatus", "sla_state", "slaState", "sla_monitor", "slaMonitor", "sla"),
    "isp": ("isp_name", "ispName", "service_provider", "serviceProvider", "isp", "isp_organization"),
    "peak_down": (
        "peak_download_utilization",
        "peakDownloadUtilization",
        "peak_rx_utilization",
        "peakRxUtilization",
        "max_rx_utilization",
        "peak_download_pct",
    ),
    "peak_up": (
        "peak_upload_utilization",
        "peakUploadUtilization",
        "peak_tx_utilization",
        "peakTxUtilization",
        "max_tx_utilization",
        "peak_upload_pct",
    ),
    "capacity_down": (
        "download_kilobits_per_second",
        "downloadKilobitsPerSecond",
        "isp_download_capacity",
        "download_capacity_kbps",
        "downloadCapacity",
    ),
    "capacity_up": (
        "upload_kilobits_per_second",
        "uploadKilobitsPerSecond",
        "isp_upload_capacity",
        "upload_capacity_kbps",
        "uploadCapacity",
    ),
    "probe_target": ("target", "host", "hostname", "server", "address"),
    "probe_type": ("type", "probe_type", "probeType", "protocol", "method"),
    "probe_latency": ("latency_average", "latencyAverage", "latency_ms", "latencyMs", "latency", "avg_latency"),
    "probe_availability": ("availability", "availability_pct", "uptime", "success_rate", "successRate"),
}

IDENTITY_KEYS = (
    "wan_networkgroup",
    "networkgroup",
    "network_group",
    "networkGroup",
    "wan",
    "wan_name",
    "interface",
    "interface_name",
    "interfaceName",
    "ifname",
    "name",
    "id",
    "key",
)

STATUS_MAP = {
    "online": STATUS_ONLINE,
    "connected": STATUS_ONLINE,
    "up": STATUS_ONLINE,
    "ok": STATUS_ONLINE,
    "active": STATUS_ONLINE,
    "degraded": STATUS_DEGRADED,
    "unstable": STATUS_DEGRADED,
    "offline": STATUS_OFFLINE,
    "disconnected": STATUS_OFFLINE,
    "down": STATUS_OFFLINE,
    "failed": STATUS_OFFLINE,
}
HEALTH_MAP = {
    "healthy": HEALTH_HEALTHY,
    "good": HEALTH_HEALTHY,
    "ok": HEALTH_HEALTHY,
    "excellent": HEALTH_HEALTHY,
    "degraded": HEALTH_DEGRADED,
    "poor": HEALTH_DEGRADED,
    "warning": HEALTH_DEGRADED,
    "bad": HEALTH_DEGRADED,
    "unhealthy": HEALTH_DEGRADED,
}
SLA_MAP = {
    "passing": SLA_PASSING,
    "pass": SLA_PASSING,
    "passed": SLA_PASSING,
    "ok": SLA_PASSING,
    "healthy": SLA_PASSING,
    "met": SLA_PASSING,
    "failing": SLA_FAILING,
    "fail": SLA_FAILING,
    "failed": SLA_FAILING,
    "violated": SLA_FAILING,
    "breached": SLA_FAILING,
}
PROBE_TYPE_MAP = {
    "icmp": "ping",
    "ping": "ping",
    "dns": "dns",
    "http": "http",
    "https": "http",
    "tcp": "tcp",
}
PROBE_TYPE_LABEL = {"ping": "Ping", "dns": "DNS", "http": "HTTP", "tcp": "TCP"}
PROBE_STATUS_MAP = {
    "good": "up",
    "ok": "up",
    "up": "up",
    "healthy": "up",
    "excellent": "up",
    "fair": "degraded",
    "warning": "degraded",
    "degraded": "degraded",
    "poor": "down",
    "bad": "down",
    "critical": "down",
    "down": "down",
    "failed": "down",
}
# Flags of v2 wan_history.health_history entries; any of these marks the SLA as failing.
SLA_FAILURE_FLAGS = ("high_latency", "packet_loss", "wan_downtime")
HEALTH_FLAGS = (*SLA_FAILURE_FLAGS, "failover_wan_active", "wan2_failover_active")


# --------------------------------------------------------------------------- helpers


def wan_group(key: str) -> str:
    """Return the UniFi network group for a WAN key (wan1 -> WAN, wan2 -> WAN2)."""
    index = int(key[3:])
    return "WAN" if index == 1 else f"WAN{index}"


def wan_label(key: str) -> str:
    """Return the UI label for a WAN key (wan1 -> WAN1)."""
    return key.upper()


def _token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def slugify(value: str) -> str:
    """Return a simple slug usable in unique ids."""
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def to_float(value: Any) -> float | None:
    """Convert a value to float, ignoring booleans, lists and garbage."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        cleaned = value.strip().rstrip("%").replace("ms", "").strip()
        try:
            return float(cleaned)
        except ValueError:
            return None
    return None


def pick(source: dict[str, Any] | None, alias: str) -> Any:
    """Return the first non-empty value for an alias group."""
    if not isinstance(source, dict):
        return None
    for key in ALIASES[alias]:
        value = source.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def pick_many(sources: Iterable[dict[str, Any]], alias: str) -> Any:
    """Return the first non-empty value for an alias group across several dicts."""
    for source in sources:
        value = pick(source, alias)
        if value is not None:
            return value
    return None


def pick_float(sources: Iterable[dict[str, Any]], alias: str) -> float | None:
    """Return the first value of an alias group that converts to float."""
    for source in sources:
        if not isinstance(source, dict):
            continue
        for key in ALIASES[alias]:
            number = to_float(source.get(key))
            if number is not None:
                return number
    return None


def map_value(value: Any, mapping: dict[str, str]) -> str | None:
    """Map free-form UniFi strings / booleans to a normalized value."""
    if value is None:
        return None
    if isinstance(value, bool):
        if mapping is SLA_MAP:
            return SLA_PASSING if value else SLA_FAILING
        if mapping is STATUS_MAP:
            return STATUS_ONLINE if value else STATUS_OFFLINE
        return None
    return mapping.get(_token(value))


def iter_dicts(obj: Any, _depth: int = 0) -> Iterator[dict[str, Any]]:
    """Yield every dict nested in a JSON structure (depth limited)."""
    if _depth > 12:
        return
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from iter_dicts(value, _depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_dicts(item, _depth + 1)


def unwrap(payload: Any) -> Any:
    """Unwrap the classic ``{"meta": ..., "data": [...]}`` envelope."""
    if isinstance(payload, dict) and isinstance(payload.get("data"), list) and ("meta" in payload or len(payload) == 1):
        return payload["data"]
    return payload


def key_summary(payload: Any, depth: int = 2) -> Any:
    """Return a compact structural summary (keys only) of a payload for logs."""
    if depth < 0:
        return type(payload).__name__
    if isinstance(payload, dict):
        return {k: key_summary(v, depth - 1) for k, v in list(payload.items())[:60]}
    if isinstance(payload, list):
        return [key_summary(payload[0], depth - 1), f"... {len(payload)} items"] if payload else []
    return type(payload).__name__


def _percent(sources: Iterable[dict[str, Any]], keys: Iterable[str]) -> float | None:
    """First value of ``keys`` across ``sources`` that is a valid percentage (0-100)."""
    keys = tuple(keys)
    for source in sources:
        for key in keys:
            number = to_float(source.get(key))
            if number is not None and 0 <= number <= 100:
                return number
    return None


def _deep_float(sources: Iterable[dict[str, Any]], key: str) -> float | None:
    """First numeric ``key`` found anywhere inside ``sources``."""
    for source in sources:
        for entry in iter_dicts(source):
            number = to_float(entry.get(key))
            if number is not None:
                return number
    return None


def _latest_health_entry(sources: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Newest SLA evaluation from v2 ``health_history`` (dicts with boolean health flags)."""
    latest: dict[str, Any] | None = None
    for source in sources:
        for entry in iter_dicts(source):
            if not any(isinstance(entry.get(flag), bool) for flag in SLA_FAILURE_FLAGS):
                continue
            if latest is None or (entry.get("timestamp") or 0) >= (latest.get("timestamp") or 0):
                latest = entry
    return latest


# --------------------------------------------------------------------------- peak tracking


class PeakTracker:
    """Keep a rolling window of throughput samples per WAN to derive 24h peaks."""

    def __init__(self, window: float = PEAK_WINDOW_SECONDS) -> None:
        """Initialize the tracker."""
        self._window = window
        self._samples: dict[str, deque[tuple[float, float, float]]] = {}

    def add(self, key: str, ts: float, down: float | None, up: float | None) -> None:
        """Add a sample (kbps)."""
        if down is None and up is None:
            return
        samples = self._samples.setdefault(key, deque())
        samples.append((ts, down or 0.0, up or 0.0))
        while samples and samples[0][0] < ts - self._window:
            samples.popleft()

    def peak(self, key: str) -> tuple[float | None, float | None]:
        """Return (peak_down_kbps, peak_up_kbps) inside the window."""
        samples = self._samples.get(key)
        if not samples:
            return None, None
        return max(s[1] for s in samples), max(s[2] for s in samples)


# --------------------------------------------------------------------------- extraction


def find_gateway(devices: Any) -> dict[str, Any] | None:
    """Return the gateway record from ``stat/device``."""
    items = unwrap(devices)
    if not isinstance(items, list):
        return None
    for device in items:
        if isinstance(device, dict) and str(device.get("type", "")).lower() in GATEWAY_TYPES:
            return device
    for device in items:
        if isinstance(device, dict) and isinstance(device.get("wan1"), dict):
            return device
    return None


def _gateway_info(gateway: dict[str, Any]) -> GatewayInfo:
    return GatewayInfo(
        name=str(gateway.get("name") or gateway.get("model") or "UniFi Gateway"),
        model=gateway.get("model_name") or gateway.get("model"),
        mac=gateway.get("mac"),
        version=gateway.get("version") or gateway.get("displayable_version"),
        ip=gateway.get("ip"),
    )


def _identity_map(gateway: dict[str, Any] | None) -> dict[str, str]:
    """Map identity tokens (WAN, wan2, eth8, ...) to WAN keys."""
    mapping: dict[str, str] = {}
    for index in range(1, MAX_WANS + 1):
        key = f"wan{index}"
        for alias in (key, wan_group(key), f"wan_{index}", f"internet{index}"):
            mapping[_token(alias)] = key
        port = (gateway or {}).get(key)
        if isinstance(port, dict) and port.get("ifname"):
            mapping[_token(port["ifname"])] = key
    return mapping


def _match_wan(entry: dict[str, Any], identity: dict[str, str]) -> str | None:
    for id_key in IDENTITY_KEYS:
        value = entry.get(id_key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            match = identity.get(_token(value))
            if match:
                return match
    return None


def collect_wan_entries(payload: Any, identity: dict[str, str]) -> dict[str, list[dict[str, Any]]]:
    """Find dicts in an arbitrary (v2) payload that describe a specific WAN."""
    result: dict[str, list[dict[str, Any]]] = {}
    for entry in iter_dicts(unwrap(payload)):
        key = _match_wan(entry, identity)
        if key:
            result.setdefault(key, []).append(entry)
    return result


def _probe_from_dict(entry: dict[str, Any], source: str) -> SlaProbe | None:
    target = pick(entry, "probe_target")
    if not isinstance(target, str) or not target:
        return None
    latency = pick_float([entry], "probe_latency")
    availability = pick_float([entry], "probe_availability")
    if latency is None and availability is None:
        return None
    raw_type = pick(entry, "probe_type")
    probe_type = PROBE_TYPE_MAP.get(_token(raw_type), _token(raw_type) or "ping") if raw_type else "ping"
    label = PROBE_TYPE_LABEL.get(probe_type, probe_type.upper())
    status_raw = entry.get("status") or entry.get("state") or entry.get("health")
    if isinstance(status_raw, str) and status_raw:
        status = PROBE_STATUS_MAP.get(_token(status_raw), status_raw.lower())
    elif availability is None:
        status = None
    elif availability <= 0:
        status = "down"
    elif availability < PROBE_DEGRADED_AVAILABILITY:
        status = "degraded"
    else:
        status = "up"
    return SlaProbe(
        key=slugify(f"{probe_type}_{target}"),
        name=f"{label} ({target})",
        probe_type=probe_type,
        target=target,
        latency_ms=latency,
        availability=availability,
        status=status,
        source=source,
    )


def extract_probes(obj: Any, source: str) -> dict[str, SlaProbe]:
    """Find SLA verification servers anywhere inside ``obj``."""
    probes: dict[str, SlaProbe] = {}
    for entry in iter_dicts(obj):
        probe = _probe_from_dict(entry, source)
        if probe and probe.key not in probes:
            probes[probe.key] = probe
    return probes


def _networkconf_wans(networkconf: Any) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    items = unwrap(networkconf)
    if not isinstance(items, list):
        return result
    for net in items:
        if not isinstance(net, dict) or str(net.get("purpose", "")).lower() != "wan":
            continue
        group = str(net.get("wan_networkgroup") or "WAN").upper()
        for index in range(1, MAX_WANS + 1):
            key = f"wan{index}"
            if wan_group(key) == group:
                result[key] = net
    return result


def _ipv6_list(value: Any) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    addresses = [v for v in value if isinstance(v, str) and v]
    return sorted(addresses, key=lambda a: a.lower().startswith("fe80"))


def _port_label(gateway: dict[str, Any], ifname: str | None) -> str | None:
    if not ifname:
        return None
    for port in gateway.get("port_table") or []:
        if isinstance(port, dict) and port.get("ifname") == ifname:
            name = port.get("name")
            if name:
                return f"{name} ({ifname})"
            if port.get("port_idx") is not None:
                return f"Port {port['port_idx']} ({ifname})"
    return ifname


def _wan_present(
    gateway: dict[str, Any],
    key: str,
    uptime_stats: dict[str, Any],
    netconf: dict[str, dict[str, Any]],
    v2_entries: dict[str, list[dict[str, Any]]],
) -> bool:
    port = gateway.get(key)
    if isinstance(port, dict) and (port.get("up") or port.get("ip") not in (None, "", "0.0.0.0")):
        return True
    if wan_group(key) in uptime_stats:
        return True
    if key in v2_entries:
        return True
    return isinstance(port, dict) and key in netconf


# --------------------------------------------------------------------------- main entry


def normalize(
    raw: dict[str, Any],
    *,
    now: float,
    peak_tracker: PeakTracker | None = None,
) -> UnifiWanSlaData:
    """Normalize raw payloads into :class:`UnifiWanSlaData`."""
    gateway = find_gateway(raw.get(RAW_DEVICES)) or {}
    identity = _identity_map(gateway)
    uptime_stats: dict[str, Any] = gateway.get("uptime_stats") or {}
    geo: dict[str, Any] = gateway.get("active_geo_info") or gateway.get("geo_info") or {}
    last_status: dict[str, Any] = gateway.get("last_wan_status") or {}
    netconf = _networkconf_wans(raw.get(RAW_NETWORKCONF))

    v2_entries: dict[str, list[dict[str, Any]]] = {}
    lb_entries = collect_wan_entries(raw.get(RAW_LOAD_BALANCING), identity)
    for source_entries in (lb_entries, collect_wan_entries(raw.get(RAW_DASHBOARD), identity)):
        for key, entries in source_entries.items():
            v2_entries.setdefault(key, []).extend(entries)

    health_wan: dict[str, Any] = {}
    health = unwrap(raw.get(RAW_HEALTH))
    if isinstance(health, list):
        health_wan = next((h for h in health if isinstance(h, dict) and h.get("subsystem") == "wan"), {})

    wans: dict[str, WanData] = {}
    for index in range(1, MAX_WANS + 1):
        key = f"wan{index}"
        if not _wan_present(gateway, key, uptime_stats, netconf, v2_entries):
            continue
        wans[key] = _build_wan(
            key,
            gateway=gateway,
            port=gateway.get(key) if isinstance(gateway.get(key), dict) else {},
            uptime=uptime_stats.get(wan_group(key)) or {},
            geo=geo.get(wan_group(key)) or {},
            last_status=last_status.get(wan_group(key)),
            netconf=netconf.get(key) or {},
            v2=v2_entries.get(key, []),
            load_balancing=lb_entries.get(key, []),
            health_wan=health_wan if index == 1 else {},
            now=now,
            peak_tracker=peak_tracker,
        )

    return UnifiWanSlaData(
        gateway=_gateway_info(gateway) if gateway else None,
        wans=wans,
        raw=raw,
    )


def _build_wan(
    key: str,
    *,
    gateway: dict[str, Any],
    port: dict[str, Any],
    uptime: dict[str, Any],
    geo: dict[str, Any],
    last_status: Any,
    netconf: dict[str, Any],
    v2: list[dict[str, Any]],
    load_balancing: list[dict[str, Any]],
    health_wan: dict[str, Any],
    now: float,
    peak_tracker: PeakTracker | None,
) -> WanData:
    wan = WanData(key=key, label=wan_label(key), network_group=wan_group(key))
    src = wan.sources
    wan.network_name = netconf.get("name")

    # --- identity / addressing
    interface = port.get("ifname") or next(
        (e.get(k) for e in v2 for k in ("ifname", "interface_name", "interfaceName") if isinstance(e.get(k), str)),
        None,
    )
    wan.interface = interface
    wan.port = _port_label(gateway, wan.interface)
    wan.ipv4 = port.get("ip") or None
    wan.ipv6 = _ipv6_list(port.get("ipv6"))
    if isinstance(port.get("speed"), (int, float)) and port["speed"] > 0:
        wan.speed_mbps = int(port["speed"])
    if isinstance(port.get("full_duplex"), bool):
        wan.full_duplex = port["full_duplex"]

    isp = pick(geo, "isp") or pick_many(v2, "isp") or pick(health_wan, "isp")
    if isinstance(isp, str):
        wan.isp = isp

    # --- throughput (bytes/s -> kbit/s)
    for attr, field_name in (("download_kbps", "rx_bytes-r"), ("upload_kbps", "tx_bytes-r")):
        value = to_float(port.get(field_name))
        if value is not None:
            setattr(wan, attr, round(value * 8 / 1000, 2))
            src[attr] = SRC_DEVICE

    # --- ISP capacity
    capabilities = netconf.get("wan_provider_capabilities") or {}
    for attr, alias in (("capacity_download_kbps", "capacity_down"), ("capacity_upload_kbps", "capacity_up")):
        value = pick_float([capabilities, netconf], alias)
        if value is not None:
            src[attr] = SRC_NETWORKCONF
        else:
            # v2 wan_details.isp.capabilities (nested)
            value = next((v for k in ALIASES[alias] if (v := _deep_float(v2, k)) is not None), None)
            if value is not None:
                src[attr] = SRC_V2
        setattr(wan, attr, value)

    # --- verification servers
    # "alerting_monitors" are the SLA verification servers shown in the UI; older
    # releases only report "monitors" (internet connectivity monitors).
    probes = extract_probes(uptime.get("alerting_monitors") or uptime.get("monitors") or [], SRC_DEVICE)
    for entry in v2:
        for probe_key, probe in extract_probes(entry, SRC_V2).items():
            existing = probes.get(probe_key)
            if existing is None:
                probes[probe_key] = probe
            else:
                existing.latency_ms = existing.latency_ms if existing.latency_ms is not None else probe.latency_ms
                existing.availability = (
                    existing.availability if existing.availability is not None else probe.availability
                )
    wan.probes = probes

    # --- latency
    value = pick_float([uptime], "latency")
    if value is not None:
        src["latency_ms"] = SRC_DEVICE
    else:
        value = to_float(port.get("latency"))
        if value is not None:
            src["latency_ms"] = SRC_DEVICE
    if value is None:
        value = pick_float(v2, "latency")
        if value is not None:
            src["latency_ms"] = SRC_V2
    if value is None:
        latencies = [p.latency_ms for p in probes.values() if p.latency_ms is not None]
        if latencies:
            value = round(mean(latencies), 1)
            src["latency_ms"] = SRC_DERIVED
    wan.latency_ms = value

    # --- internet uptime 24h
    # v2 wan_history reports the real 24h percentage; uptime_stats.availability only
    # covers the time since the gateway booted.
    value = _percent(v2, (*ALIASES["uptime"], "uptime"))
    if value is not None:
        src["uptime_24h"] = SRC_V2
    else:
        value = pick_float([uptime], "uptime")
        if value is not None:
            src["uptime_24h"] = SRC_DEVICE
    wan.uptime_24h = value

    # --- downtime events (v2 wan_history.downtime_history)
    downtimes = [d for e in v2 for d in iter_dicts(e) if isinstance(d.get("downtime_in_seconds"), (int, float))]
    if downtimes:
        unique = {d.get("id") or (d.get("timestamp"), d["downtime_in_seconds"]): d for d in downtimes}
        wan.sla_details["downtime_events_24h"] = len(unique)
        wan.sla_details["downtime_seconds_24h"] = sum(d["downtime_in_seconds"] for d in unique.values())

    # --- packet loss
    value = pick_float([uptime, port], "packet_loss")
    if value is not None:
        src["packet_loss"] = SRC_DEVICE
    else:
        value = pick_float(v2, "packet_loss")
        if value is not None:
            src["packet_loss"] = SRC_V2
    if value is None:
        avail = [p.availability for p in probes.values() if p.availability is not None]
        if avail:
            value = round(max(0.0, 100.0 - mean(avail)), 2)
            src["packet_loss"] = SRC_DERIVED
    wan.packet_loss = value

    # --- SLA monitor
    sla = map_value(pick_many([uptime, *v2], "sla"), SLA_MAP)
    latest = _latest_health_entry(v2)
    if sla is not None:
        src["sla_status"] = SRC_V2 if pick(uptime, "sla") is None else SRC_DEVICE
    elif latest is not None:
        # v2 wan_history.health_history: the newest 5-minute SLA evaluation
        flags = {name: bool(latest.get(name)) for name in HEALTH_FLAGS if name in latest}
        wan.sla_details.update(flags)
        if latest.get("sla_verification_server"):
            wan.sla_details["sla_verification_server"] = latest["sla_verification_server"]
        sla = SLA_FAILING if any(flags.get(f) for f in SLA_FAILURE_FLAGS) else SLA_PASSING
        src["sla_status"] = SRC_V2
    elif probes:
        failing = any(
            (p.availability is not None and p.availability < SLA_FALLBACK_MIN_AVAILABILITY)
            or p.status in ("down", "failed", "failing")
            for p in probes.values()
        )
        sla = SLA_FAILING if failing else SLA_PASSING
        src["sla_status"] = SRC_DERIVED
    wan.sla_status = sla

    # --- connection status
    status = None
    for candidate, source in ((last_status, SRC_DEVICE), (pick_many(v2, "status"), SRC_V2)):
        status = map_value(candidate, STATUS_MAP)
        if status:
            src["status"] = source
            break
    if status is None and isinstance(port.get("up"), bool):
        status = STATUS_ONLINE if port["up"] else STATUS_OFFLINE
        src["status"] = SRC_DEVICE
    wan.status = status

    # --- connection health
    health = map_value(pick_many(v2, "health"), HEALTH_MAP)
    if health is not None:
        src["health"] = SRC_V2
    elif status is not None:
        healthy = status == STATUS_ONLINE and sla != SLA_FAILING
        health = HEALTH_HEALTHY if healthy else HEALTH_DEGRADED
        src["health"] = SRC_DERIVED
    wan.health = health
    if status == STATUS_ONLINE and (health == HEALTH_DEGRADED or sla == SLA_FAILING):
        wan.status = STATUS_DEGRADED

    # --- load balancing / failover state
    for entry in load_balancing:
        for field_name in ("mode", "priority", "weight", "state", "status", "failover_priority", "load_balance_weight"):
            if field_name in entry and not isinstance(entry[field_name], (dict, list)):
                wan.load_balancing.setdefault(field_name, entry[field_name])
    for entry in v2:
        for field_name in ("is_active", "uplink_type"):
            if field_name in entry and not isinstance(entry[field_name], (dict, list)):
                wan.load_balancing.setdefault(field_name, entry[field_name])

    # --- peak utilization 24h
    for attr, alias in (("peak_download_pct", "peak_down"), ("peak_upload_pct", "peak_up")):
        value = pick_float(v2, alias)
        if value is not None:
            setattr(wan, attr, value)
            src[attr] = SRC_V2
    # v2 wan_details.stats.activity.max_{rx,tx}_bytes-r: peak bytes/s in the dashboard window
    for attr, rate_attr, field_name, capacity in (
        ("peak_download_pct", "peak_download_kbps", "max_rx_bytes-r", wan.capacity_download_kbps),
        ("peak_upload_pct", "peak_upload_kbps", "max_tx_bytes-r", wan.capacity_upload_kbps),
    ):
        peak_bytes = _deep_float(v2, field_name)
        if peak_bytes is None:
            continue
        peak_kbps = round(peak_bytes * 8 / 1000, 1)
        setattr(wan, rate_attr, peak_kbps)
        if getattr(wan, attr) is None and capacity:
            setattr(wan, attr, round(min(peak_kbps / capacity * 100, 999.0), 1))
            src[attr] = SRC_V2
    if peak_tracker is not None:
        peak_tracker.add(key, now, wan.download_kbps, wan.upload_kbps)
        peak_down, peak_up = peak_tracker.peak(key)
        for attr, peak, capacity in (
            ("peak_download_pct", peak_down, wan.capacity_download_kbps),
            ("peak_upload_pct", peak_up, wan.capacity_upload_kbps),
        ):
            if getattr(wan, attr) is None and peak is not None and capacity:
                setattr(wan, attr, round(min(peak / capacity * 100, 999.0), 1))
                src[attr] = SRC_OBSERVED

    return wan
