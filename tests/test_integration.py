"""End-to-end tests: config flow, setup, sensors and re-auth with a mocked gateway."""

from __future__ import annotations

import copy
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.unifi_wan_sla.api import UnifiWanSlaAuthError, UnifiWanSlaNotFoundError
from custom_components.unifi_wan_sla.const import (
    AUTH_LOCAL_USER,
    CONF_AUTH_TYPE,
    CONF_HOST,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_SITE,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
    DOMAIN,
)
from custom_components.unifi_wan_sla.diagnostics import async_get_config_entry_diagnostics

from .test_normalizer import DEVICES, NETWORKCONF

API = "custom_components.unifi_wan_sla.api.UnifiWanSlaApi"


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable custom integrations."""
    return


@pytest.fixture
def mock_api():
    with (
        patch(f"{API}.get_devices", AsyncMock(return_value=copy.deepcopy(DEVICES))) as devices,
        patch(f"{API}.get_health", AsyncMock(return_value={"meta": {"rc": "ok"}, "data": []})),
        patch(f"{API}.get_network_conf", AsyncMock(return_value=NETWORKCONF)),
        patch(f"{API}.get_load_balancing", AsyncMock(side_effect=UnifiWanSlaNotFoundError("404"))),
        patch(f"{API}.get_aggregated_dashboard", AsyncMock(return_value={})),
    ):
        yield devices


ENTRY_DATA = {
    CONF_HOST: "https://192.168.1.1",
    CONF_SITE: "default",
    CONF_AUTH_TYPE: AUTH_LOCAL_USER,
    CONF_VERIFY_SSL: False,
    CONF_USERNAME: "ha",
    CONF_PASSWORD: "secret",
}


async def test_config_flow_local_user(hass: HomeAssistant, mock_api) -> None:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "user"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_HOST: "192.168.1.1",
            CONF_SITE: "default",
            CONF_AUTH_TYPE: AUTH_LOCAL_USER,
            CONF_VERIFY_SSL: False,
            CONF_SCAN_INTERVAL: 30,
        },
    )
    assert result["step_id"] == "local_user"

    with patch(f"{API}.get_devices", AsyncMock(side_effect=UnifiWanSlaAuthError("bad"))):
        bad = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_USERNAME: "ha", CONF_PASSWORD: "wrong"}
        )
    assert bad["errors"] == {"base": "invalid_auth"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: "ha", CONF_PASSWORD: "secret"}
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_HOST] == "https://192.168.1.1"
    assert result["options"] == {CONF_SCAN_INTERVAL: 30}

    # duplicate prevention
    again = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    again = await hass.config_entries.flow.async_configure(
        again["flow_id"],
        {
            CONF_HOST: "https://192.168.1.1/",
            CONF_SITE: "default",
            CONF_AUTH_TYPE: AUTH_LOCAL_USER,
            CONF_VERIFY_SSL: False,
            CONF_SCAN_INTERVAL: 30,
        },
    )
    assert again["type"] is FlowResultType.ABORT and again["reason"] == "already_configured"


async def test_setup_creates_sensors(hass: HomeAssistant, mock_api) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data=ENTRY_DATA, unique_id="https://192.168.1.1|default")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED

    states = {s.entity_id: s for s in hass.states.async_all("sensor")}
    conn = states["sensor.udm_pro_se_wan1_connection_state"]
    assert conn.state == "online"
    assert conn.attributes["service_provider"] == "Antik Telecom"
    assert states["sensor.udm_pro_se_wan1_sla_monitor"].state == "passing"
    assert float(states["sensor.udm_pro_se_wan1_latency"].state) == 7
    assert float(states["sensor.udm_pro_se_wan1_download_throughput"].state) == 10000
    probe = states["sensor.udm_pro_se_wan1_dns_8_8_8_8_latency"]
    assert float(probe.state) == 11
    assert probe.attributes["target"] == "8.8.8.8"
    assert probe.attributes["probe_type"] == "dns"
    assert "sensor.udm_pro_se_wan1_ping_ping_ui_com_availability" in states

    # new verification server appears -> new entities are added dynamically
    devices = copy.deepcopy(DEVICES)
    devices["data"][1]["uptime_stats"]["WAN"]["monitors"].append(
        {"availability": 100.0, "latency_average": 20, "target": "9.9.9.9", "type": "dns"}
    )
    mock_api.return_value = devices
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert hass.states.get("sensor.udm_pro_se_wan1_dns_9_9_9_9_latency").state == "20.0"

    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert diag["entry"][CONF_PASSWORD] == "**REDACTED**"
    assert "v2_wan_load_balancing" in diag["endpoint_errors"]

    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_auth_failure_starts_reauth(hass: HomeAssistant, mock_api) -> None:
    mock_api.side_effect = UnifiWanSlaAuthError("expired")
    entry = MockConfigEntry(domain=DOMAIN, data=ENTRY_DATA, unique_id="x")
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress()
    assert any(f["context"]["source"] == "reauth" for f in flows)
