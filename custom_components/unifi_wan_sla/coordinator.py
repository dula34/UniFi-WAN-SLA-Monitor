"""Data update coordinator for the UniFi WAN SLA Monitor integration."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    UnifiWanSlaApi,
    UnifiWanSlaAuthError,
    UnifiWanSlaError,
    UnifiWanSlaNotFoundError,
    UnifiWanSlaSiteError,
)
from .const import (
    CONF_SCAN_INTERVAL,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    RAW_DASHBOARD,
    RAW_DEVICES,
    RAW_HEALTH,
    RAW_LOAD_BALANCING,
    RAW_NETWORKCONF,
)
from .models import UnifiWanSlaData
from .normalizer import PeakTracker, find_gateway, key_summary, normalize

_LOGGER = logging.getLogger(__name__)

type UnifiWanSlaConfigEntry = ConfigEntry[UnifiWanSlaCoordinator]


class UnifiWanSlaCoordinator(DataUpdateCoordinator[UnifiWanSlaData]):
    """Poll the UniFi gateway and normalize WAN / SLA metrics."""

    config_entry: UnifiWanSlaConfigEntry

    def __init__(self, hass: HomeAssistant, entry: UnifiWanSlaConfigEntry, api: UnifiWanSlaApi) -> None:
        """Initialize the coordinator."""
        interval = entry.options.get(CONF_SCAN_INTERVAL, entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(seconds=int(interval)),
        )
        self.api = api
        self._peaks = PeakTracker()
        # Optional endpoints that returned 404 / 401 are skipped until reload.
        self._unsupported: dict[str, str] = {}
        self._schema_logged = False
        self._warned_no_probes: set[str] = set()

    async def _async_update_data(self) -> UnifiWanSlaData:
        try:
            devices = await self.api.get_devices()
        except UnifiWanSlaAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except UnifiWanSlaSiteError as err:
            raise UpdateFailed(f"UniFi site not found: {err}") from err
        except UnifiWanSlaError as err:
            raise UpdateFailed(f"Error communicating with UniFi gateway: {err}") from err

        if find_gateway(devices) is None:
            raise UpdateFailed("No UniFi gateway found in stat/device response")

        optional: dict[str, Callable[[], Awaitable[Any]]] = {
            RAW_HEALTH: self.api.get_health,
            RAW_NETWORKCONF: self.api.get_network_conf,
            RAW_LOAD_BALANCING: self.api.get_load_balancing,
            RAW_DASHBOARD: self.api.get_aggregated_dashboard,
        }
        names = [name for name in optional if name not in self._unsupported]
        results = await asyncio.gather(*(optional[name]() for name in names), return_exceptions=True)

        raw: dict[str, Any] = {RAW_DEVICES: devices}
        errors: dict[str, str] = dict(self._unsupported)
        for name, result in zip(names, results, strict=True):
            if isinstance(result, UnifiWanSlaNotFoundError | UnifiWanSlaAuthError):
                # Endpoint missing on this Network version, or not allowed for an API key.
                self._unsupported[name] = str(result)
                errors[name] = str(result)
                _LOGGER.info("Optional endpoint %s disabled until reload: %s", name, result)
            elif isinstance(result, BaseException):
                errors[name] = str(result)
                _LOGGER.debug("Optional endpoint %s failed: %s", name, result)
            else:
                raw[name] = result

        try:
            data = normalize(raw, now=time.time(), peak_tracker=self._peaks)
        except Exception as err:  # noqa: BLE001 - never break polling on schema surprises
            _LOGGER.exception("Failed to normalize UniFi payloads; download diagnostics and open an issue")
            raise UpdateFailed(f"Unexpected UniFi payload: {err}") from err
        data.endpoint_errors = errors

        self._log_schema(data)
        return data

    def _log_schema(self, data: UnifiWanSlaData) -> None:
        """Log payload structure once and warn about missing SLA data."""
        if not self._schema_logged:
            self._schema_logged = True
            if _LOGGER.isEnabledFor(logging.DEBUG):
                gateway = find_gateway(data.raw.get(RAW_DEVICES)) or {}
                _LOGGER.debug(
                    "UniFi schema: gateway keys=%s, uptime_stats=%s, wan1=%s, optional=%s",
                    sorted(gateway),
                    key_summary(gateway.get("uptime_stats"), 3),
                    key_summary(gateway.get("wan1"), 1),
                    {k: key_summary(v, 2) for k, v in data.raw.items() if k != RAW_DEVICES},
                )
                for wan in data.wans.values():
                    _LOGGER.debug("Normalized %s: sources=%s probes=%s", wan.label, wan.sources, list(wan.probes))
            if not data.wans:
                _LOGGER.warning(
                    "No WAN interfaces detected. Download the integration diagnostics to inspect raw payloads"
                )
        for wan in data.wans.values():
            if not wan.probes and wan.key not in self._warned_no_probes and wan.status != "offline":
                self._warned_no_probes.add(wan.key)
                _LOGGER.info(
                    "No SLA verification servers found for %s; if UniFi shows them, download the "
                    "integration diagnostics and check the raw payload keys",
                    wan.label,
                )
