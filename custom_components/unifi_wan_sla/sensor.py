"""Sensor platform for the UniFi WAN SLA Monitor integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory, UnitOfDataRate, UnitOfTime
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.typing import StateType
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import CONF_SITE, DEFAULT_SITE, DOMAIN, MANUFACTURER, SLA_OPTIONS, STATUS_OPTIONS
from .coordinator import UnifiWanSlaConfigEntry, UnifiWanSlaCoordinator
from .models import SlaProbe, WanData

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class WanSensorDescription(SensorEntityDescription):
    """Describes a per-WAN sensor."""

    value_fn: Callable[[WanData], StateType]
    attrs_fn: Callable[[WanData], dict[str, Any]] | None = None
    source_field: str | None = None


@dataclass(frozen=True, kw_only=True)
class ProbeSensorDescription(SensorEntityDescription):
    """Describes a per-verification-server sensor."""

    value_fn: Callable[[SlaProbe], StateType]


def _connection_attrs(wan: WanData) -> dict[str, Any]:
    return {
        "interface": wan.label,
        "network_name": wan.network_name,
        "connection_health": wan.health,
        "service_provider": wan.isp,
        "port": wan.port,
        "ifname": wan.interface,
        "ipv4_address": wan.ipv4,
        "ipv6_address": wan.ipv6[0] if wan.ipv6 else None,
        "ipv6_addresses": wan.ipv6,
        "link_speed": wan.link_speed,
        "speed_mbps": wan.speed_mbps,
        "duplex": wan.duplex,
        "isp_download_capacity_kbps": wan.capacity_download_kbps,
        "isp_upload_capacity_kbps": wan.capacity_upload_kbps,
        "sla_monitor": wan.sla_status,
        "downtime_events_24h": wan.sla_details.get("downtime_events_24h"),
        "downtime_seconds_24h": wan.sla_details.get("downtime_seconds_24h"),
        "load_balancing": wan.load_balancing or None,
        "data_sources": wan.sources,
    }


def _sla_attrs(wan: WanData) -> dict[str, Any]:
    return {
        "verification_servers": len(wan.probes),
        "failing_servers": [p.name for p in wan.probes.values() if p.status not in (None, "up", "ok")],
        "derived": wan.sources.get("sla_status") == "derived",
        **{k: v for k, v in wan.sla_details.items() if not k.startswith("downtime_")},
    }


WAN_SENSORS: tuple[WanSensorDescription, ...] = (
    WanSensorDescription(
        key="connection_state",
        translation_key="connection_state",
        device_class=SensorDeviceClass.ENUM,
        options=STATUS_OPTIONS,
        value_fn=lambda w: w.status,
        attrs_fn=_connection_attrs,
    ),
    WanSensorDescription(
        key="sla_monitor",
        translation_key="sla_monitor",
        device_class=SensorDeviceClass.ENUM,
        options=SLA_OPTIONS,
        value_fn=lambda w: w.sla_status,
        attrs_fn=_sla_attrs,
    ),
    WanSensorDescription(
        key="latency",
        translation_key="latency",
        native_unit_of_measurement=UnitOfTime.MILLISECONDS,
        device_class=SensorDeviceClass.DURATION,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value_fn=lambda w: w.latency_ms,
        source_field="latency_ms",
    ),
    WanSensorDescription(
        key="packet_loss",
        translation_key="packet_loss",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda w: w.packet_loss,
        source_field="packet_loss",
    ),
    WanSensorDescription(
        key="uptime_24h",
        translation_key="uptime_24h",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda w: w.uptime_24h,
        source_field="uptime_24h",
    ),
    WanSensorDescription(
        key="download_throughput",
        translation_key="download_throughput",
        native_unit_of_measurement=UnitOfDataRate.KILOBITS_PER_SECOND,
        device_class=SensorDeviceClass.DATA_RATE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        value_fn=lambda w: w.download_kbps,
        source_field="download_kbps",
    ),
    WanSensorDescription(
        key="upload_throughput",
        translation_key="upload_throughput",
        native_unit_of_measurement=UnitOfDataRate.KILOBITS_PER_SECOND,
        device_class=SensorDeviceClass.DATA_RATE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
        value_fn=lambda w: w.upload_kbps,
        source_field="upload_kbps",
    ),
    WanSensorDescription(
        key="peak_download_utilization",
        translation_key="peak_download_utilization",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value_fn=lambda w: w.peak_download_pct,
        attrs_fn=lambda w: {"peak_kbps": w.peak_download_kbps, "isp_download_capacity_kbps": w.capacity_download_kbps},
        source_field="peak_download_pct",
    ),
    WanSensorDescription(
        key="peak_upload_utilization",
        translation_key="peak_upload_utilization",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value_fn=lambda w: w.peak_upload_pct,
        attrs_fn=lambda w: {"peak_kbps": w.peak_upload_kbps, "isp_upload_capacity_kbps": w.capacity_upload_kbps},
        source_field="peak_upload_pct",
    ),
    WanSensorDescription(
        key="ipv4_address",
        translation_key="ipv4_address",
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        value_fn=lambda w: w.ipv4,
    ),
)

PROBE_SENSORS: tuple[ProbeSensorDescription, ...] = (
    ProbeSensorDescription(
        key="probe_latency",
        translation_key="probe_latency",
        native_unit_of_measurement=UnitOfTime.MILLISECONDS,
        device_class=SensorDeviceClass.DURATION,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value_fn=lambda p: p.latency_ms,
    ),
    ProbeSensorDescription(
        key="probe_availability",
        translation_key="probe_availability",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda p: p.availability,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: UnifiWanSlaConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up sensors and add new ones whenever a WAN / verification server appears."""
    coordinator = entry.runtime_data
    known: set[str] = set()

    @callback
    def _add_new_entities() -> None:
        if coordinator.data is None:
            return
        new: list[SensorEntity] = []
        for wan_key, wan in coordinator.data.wans.items():
            for description in WAN_SENSORS:
                uid = f"{wan_key}_{description.key}"
                if uid not in known:
                    known.add(uid)
                    new.append(UnifiWanSensor(coordinator, wan_key, description))
            for probe_key in wan.probes:
                for probe_description in PROBE_SENSORS:
                    uid = f"{wan_key}_{probe_key}_{probe_description.key}"
                    if uid not in known:
                        known.add(uid)
                        new.append(UnifiProbeSensor(coordinator, wan_key, probe_key, probe_description))
        if new:
            async_add_entities(new)

    _add_new_entities()
    entry.async_on_unload(coordinator.async_add_listener(_add_new_entities))


class UnifiWanBaseEntity(CoordinatorEntity[UnifiWanSlaCoordinator]):
    """Common base: one Home Assistant device per WAN interface."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: UnifiWanSlaCoordinator, wan_key: str) -> None:
        """Initialize the entity."""
        super().__init__(coordinator)
        self._wan_key = wan_key
        entry = coordinator.config_entry
        self._uid_prefix = f"{entry.unique_id or entry.entry_id}_{wan_key}"
        wan = coordinator.data.wans[wan_key]
        gateway = coordinator.data.gateway
        site = entry.data.get(CONF_SITE, DEFAULT_SITE)
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._uid_prefix)},
            name=f"{gateway.name} {wan.label}" if gateway else wan.label,
            manufacturer=MANUFACTURER,
            model=f"{gateway.model} WAN" if gateway and gateway.model else "UniFi WAN",
            sw_version=gateway.version if gateway else None,
            configuration_url=f"{coordinator.api.base_url}/network/{site}/dashboard",
        )

    @property
    def wan(self) -> WanData | None:
        """Return current WAN data."""
        if self.coordinator.data is None:
            return None
        return self.coordinator.data.wans.get(self._wan_key)

    @property
    def available(self) -> bool:
        """Entity is available while the WAN is present in the latest data."""
        return super().available and self.wan is not None


class UnifiWanSensor(UnifiWanBaseEntity, SensorEntity):
    """Per-WAN sensor."""

    entity_description: WanSensorDescription

    def __init__(self, coordinator: UnifiWanSlaCoordinator, wan_key: str, description: WanSensorDescription) -> None:
        """Initialize the sensor."""
        super().__init__(coordinator, wan_key)
        self.entity_description = description
        self._attr_unique_id = f"{self._uid_prefix}_{description.key}"

    @property
    def native_value(self) -> StateType:
        """Return the state."""
        wan = self.wan
        return self.entity_description.value_fn(wan) if wan else None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return extra attributes."""
        wan = self.wan
        if wan is None:
            return None
        attrs: dict[str, Any] = {}
        if self.entity_description.attrs_fn:
            attrs.update(self.entity_description.attrs_fn(wan))
        if (field := self.entity_description.source_field) and field in wan.sources:
            attrs["source"] = wan.sources[field]
        return attrs or None


class UnifiProbeSensor(UnifiWanBaseEntity, SensorEntity):
    """Per-verification-server sensor (latency / availability)."""

    entity_description: ProbeSensorDescription

    def __init__(
        self,
        coordinator: UnifiWanSlaCoordinator,
        wan_key: str,
        probe_key: str,
        description: ProbeSensorDescription,
    ) -> None:
        """Initialize the sensor."""
        super().__init__(coordinator, wan_key)
        self.entity_description = description
        self._probe_key = probe_key
        probe = coordinator.data.wans[wan_key].probes[probe_key]
        self._attr_unique_id = f"{self._uid_prefix}_{probe_key}_{description.key}"
        self._attr_translation_placeholders = {"probe": probe.name}

    @property
    def probe(self) -> SlaProbe | None:
        """Return current probe data."""
        wan = self.wan
        return wan.probes.get(self._probe_key) if wan else None

    @property
    def available(self) -> bool:
        """Available while the verification server is still reported."""
        return super().available and self.probe is not None

    @property
    def native_value(self) -> StateType:
        """Return the state."""
        probe = self.probe
        return self.entity_description.value_fn(probe) if probe else None

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return probe attributes."""
        probe = self.probe
        if probe is None:
            return None
        return {
            "target": probe.target,
            "probe_type": probe.probe_type,
            "status": probe.status,
            "source": probe.source,
        }
