"""Unit tests for the payload normalizer (no running Home Assistant needed)."""

from __future__ import annotations

from custom_components.unifi_wan_sla.const import (
    RAW_DASHBOARD,
    RAW_DEVICES,
    RAW_LOAD_BALANCING,
    RAW_NETWORKCONF,
)
from custom_components.unifi_wan_sla.normalizer import PeakTracker, normalize

DEVICES = {
    "meta": {"rc": "ok"},
    "data": [
        {"type": "uap", "name": "AP"},
        {
            "type": "udm",
            "name": "UDM Pro SE",
            "model": "UDMPROSE",
            "version": "4.1.13",
            "mac": "aa:bb:cc:dd:ee:ff",
            "port_table": [{"ifname": "eth8", "port_idx": 9, "name": "Port 9"}],
            "wan1": {
                "ifname": "eth8",
                "up": True,
                "ip": "203.0.113.10",
                "ipv6": ["fe80::1", "2001:db8::10"],
                "speed": 1000,
                "full_duplex": True,
                "rx_bytes-r": 1_250_000,
                "tx_bytes-r": 125_000,
            },
            "wan2": {"ifname": "eth9", "up": False, "ip": "0.0.0.0"},
            "last_wan_status": {"WAN": "online"},
            "active_geo_info": {"WAN": {"isp_name": "Antik Telecom"}},
            "uptime_stats": {
                "WAN": {
                    "availability": 99.95,
                    "latency_average": 7,
                    "monitors": [
                        {"availability": 100.0, "latency_average": 5, "target": "speedtest.antik.sk", "type": "icmp"},
                        {"availability": 100.0, "latency_average": 9, "target": "1.1.1.1", "type": "dns"},
                        {"availability": 99.5, "latency_average": 11, "target": "8.8.8.8", "type": "dns"},
                        {"availability": 100.0, "latency_average": 14, "target": "ping.ui.com", "type": "icmp"},
                    ],
                }
            },
        },
    ],
}

NETWORKCONF = {
    "meta": {"rc": "ok"},
    "data": [
        {
            "purpose": "wan",
            "wan_networkgroup": "WAN",
            "name": "Primary (WAN1)",
            "wan_provider_capabilities": {
                "download_kilobits_per_second": 1_000_000,
                "upload_kilobits_per_second": 500_000,
            },
        },
        {"purpose": "corporate", "name": "LAN"},
    ],
}


def test_full_normalization() -> None:
    data = normalize(
        {RAW_DEVICES: DEVICES, RAW_NETWORKCONF: NETWORKCONF},
        now=1000.0,
        peak_tracker=PeakTracker(),
    )
    assert data.gateway and data.gateway.name == "UDM Pro SE"
    assert list(data.wans) == ["wan1"]  # wan2 down without IP / stats -> skipped
    wan = data.wans["wan1"]
    assert wan.status == "online"
    assert wan.health == "healthy"
    assert wan.isp == "Antik Telecom"
    assert wan.port == "Port 9 (eth8)"
    assert wan.ipv6[0] == "2001:db8::10"
    assert wan.link_speed == "1 GbE"
    assert wan.duplex == "Full Duplex"
    assert wan.latency_ms == 7
    assert wan.uptime_24h == 99.95
    assert wan.download_kbps == 10_000
    assert wan.upload_kbps == 1_000
    assert wan.capacity_download_kbps == 1_000_000
    assert wan.peak_download_pct == 1.0
    assert wan.sources["peak_download_pct"] == "observed"
    assert wan.sla_status == "passing"
    assert wan.packet_loss == 0.12
    assert wan.sources["packet_loss"] == "derived"
    assert set(wan.probes) == {"ping_speedtest_antik_sk", "dns_1_1_1_1", "dns_8_8_8_8", "ping_ping_ui_com"}
    probe = wan.probes["dns_8_8_8_8"]
    assert probe.name == "DNS (8.8.8.8)"
    assert probe.status == "up"
    assert wan.probes["ping_ping_ui_com"].name == "Ping (ping.ui.com)"


def test_v2_overrides_and_degraded() -> None:
    dashboard = {
        "wan": {
            "wans": [
                {
                    "wan_networkgroup": "WAN",
                    "packetLoss": 3.5,
                    "slaStatus": "FAILING",
                    "peakDownloadUtilization": 87.5,
                    "health": "degraded",
                }
            ]
        }
    }
    load_balancing = {"mode": "FAILOVER_ONLY", "wans": [{"interface_name": "eth8", "priority": 1, "state": "ACTIVE"}]}
    data = normalize(
        {RAW_DEVICES: DEVICES, RAW_DASHBOARD: dashboard, RAW_LOAD_BALANCING: load_balancing},
        now=0.0,
    )
    wan = data.wans["wan1"]
    assert wan.packet_loss == 3.5
    assert wan.sources["packet_loss"] == "v2"
    assert wan.sla_status == "failing"
    assert wan.peak_download_pct == 87.5
    assert wan.health == "degraded"
    assert wan.status == "degraded"
    assert wan.load_balancing["priority"] == 1


def test_offline_and_missing_gateway() -> None:
    devices = {"data": [{"type": "udm", "name": "GW", "wan1": {"ifname": "eth8", "up": False, "ip": "1.2.3.4"}}]}
    wan = normalize({RAW_DEVICES: devices}, now=0.0).wans["wan1"]
    assert wan.status == "offline"
    assert wan.health == "degraded"
    assert wan.sla_status is None

    empty = normalize({RAW_DEVICES: {"data": []}}, now=0.0)
    assert empty.gateway is None and empty.wans == {}


def test_peak_tracker_window() -> None:
    tracker = PeakTracker(window=10)
    tracker.add("wan1", 0, 100, 10)
    tracker.add("wan1", 5, 50, 5)
    assert tracker.peak("wan1") == (100, 10)
    tracker.add("wan1", 20, 20, 2)
    assert tracker.peak("wan1") == (20, 2)


def test_unifi_network_v10_schema() -> None:
    """Shape reported by a UDM on UniFi OS 6 / Network 10 (alerting_monitors + v2 wan_history)."""
    gateway = {
        "type": "udm",
        "name": "GW",
        "wan1": {"ifname": "eth4", "up": True, "ip": "10.0.0.2", "rx_bytes-r": 0, "tx_bytes-r": 0},
        "last_wan_status": {"WAN": "online"},
        "uptime_stats": {
            "WAN": {
                "availability": 100.0,
                "latency_average": 0,
                "uptime": 5685,
                "alerting_monitors": [
                    {
                        "availability": 100.0,
                        "health": "good",
                        "latency_average": 0,
                        "target": "isp.example",
                        "type": "icmp",
                    },
                    {
                        "availability": 100.0,
                        "health": "poor",
                        "latency_average": 28,
                        "target": "8.8.8.8",
                        "type": "dns",
                    },
                ],
                "monitors": [
                    {"availability": 100.0, "latency_average": 24, "target": "google.com", "type": "icmp"},
                ],
            }
        },
    }
    dashboard = {
        "wan": {
            "wan_details": [
                {
                    "network_group": "WAN",
                    "isp": {"name": "ISP", "capabilities": {"download_kilobits_per_second": 1_000_000}},
                    "stats": {"activity": {"max_rx_bytes-r": 77_229_311, "max_tx_bytes-r": 24_855_564}},
                    "status": {"interface_name": "eth4", "is_active": True, "state": "up", "uplink_type": "wired"},
                }
            ]
        },
        "wan_history": {
            "wan_history_details": [
                {
                    "network_group": "WAN",
                    "uptime": 99.96,
                    "downtime_history": [
                        {"id": "a", "downtime_in_seconds": 5, "wan_network_group": "WAN"},
                        {"id": "b", "downtime_in_seconds": 14, "wan_network_group": "WAN"},
                    ],
                    "health_history": [
                        {"timestamp": 1, "high_latency": False, "packet_loss": False, "wan_downtime": False},
                        {
                            "timestamp": 2,
                            "high_latency": True,
                            "packet_loss": False,
                            "wan_downtime": False,
                            "sla_verification_server": "isp.example",
                        },
                    ],
                }
            ]
        },
    }
    wan = normalize({RAW_DEVICES: {"data": [gateway]}, RAW_DASHBOARD: dashboard}, now=0.0).wans["wan1"]
    assert set(wan.probes) == {"ping_isp_example", "dns_8_8_8_8"}  # monitors ignored
    assert wan.probes["dns_8_8_8_8"].status == "down"
    assert wan.uptime_24h == 99.96 and wan.sources["uptime_24h"] == "v2"
    assert wan.peak_download_kbps == 617834.5
    assert wan.peak_download_pct == 61.8
    assert wan.sla_status == "failing" and wan.sources["sla_status"] == "v2"
    assert wan.sla_details["high_latency"] is True
    assert wan.sla_details["sla_verification_server"] == "isp.example"
    assert wan.sla_details["downtime_events_24h"] == 2
    assert wan.sla_details["downtime_seconds_24h"] == 19
    assert wan.status == "degraded"
    assert wan.load_balancing["is_active"] is True
