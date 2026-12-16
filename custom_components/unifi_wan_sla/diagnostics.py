"""Diagnostics for UniFi WAN SLA Monitor: raw payloads to adapt to new UniFi schemas."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from .const import CONF_API_KEY, CONF_PASSWORD, CONF_USERNAME, RAW_DEVICES
from .coordinator import UnifiWanSlaConfigEntry
from .normalizer import find_gateway, key_summary

TO_REDACT = {
    CONF_PASSWORD,
    CONF_API_KEY,
    CONF_USERNAME,
    "x_passphrase",
    "x_password",
    "x_authkey",
    "x_ssh_password",
    "x_ssh_username",
    "x_ssh_keys",
    "x_wireguard_private_key",
    "x_ipsec_pre_shared_key",
    "x_shared_secret",
    "x_iapp_key",
    "serial",
    "license",
    "mac",
    "gateway_mac",
    "ip",
    "ipv6",
    "wan_ip",
    "wan_ip6",
    "ipv4_address",
    "ipv6_address",
    "ipv6_addresses",
    "wan_username",
    "x_wan_password",
    "anon_id",
    "device_id",
    "latitude",
    "longitude",
    "address",
}


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry: UnifiWanSlaConfigEntry) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    coordinator = entry.runtime_data
    data = coordinator.data
    if data is None:
        return {"entry": async_redact_data(dict(entry.data), TO_REDACT), "data": None}

    gateway = find_gateway(data.raw.get(RAW_DEVICES)) or {}
    return {
        "entry": async_redact_data(dict(entry.data), TO_REDACT),
        "options": dict(entry.options),
        "endpoint_errors": data.endpoint_errors,
        "normalized": async_redact_data(
            {
                "gateway": asdict(data.gateway) if data.gateway else None,
                "wans": {key: asdict(wan) for key, wan in data.wans.items()},
            },
            TO_REDACT,
        ),
        "schema": {
            "gateway_keys": sorted(gateway),
            "uptime_stats": key_summary(gateway.get("uptime_stats"), 4),
            "wan_ports": {k: key_summary(gateway.get(k), 1) for k in ("wan1", "wan2", "wan3", "wan4") if k in gateway},
            "optional": {k: key_summary(v, 3) for k, v in data.raw.items() if k != RAW_DEVICES},
        },
        "raw": {
            "gateway": async_redact_data(gateway, TO_REDACT),
            **{k: async_redact_data(v, TO_REDACT) for k, v in data.raw.items() if k != RAW_DEVICES},
        },
    }
