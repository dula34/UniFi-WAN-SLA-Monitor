"""Config flow for the UniFi WAN SLA Monitor integration."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import (
    UnifiWanSlaApi,
    UnifiWanSlaAuthError,
    UnifiWanSlaConnectionError,
    UnifiWanSlaNoGatewayError,
    UnifiWanSlaSiteError,
    normalize_host,
)
from .const import (
    AUTH_API_KEY,
    AUTH_LOCAL_USER,
    AUTH_TYPES,
    CONF_API_KEY,
    CONF_AUTH_TYPE,
    CONF_HOST,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_SITE,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SITE,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

PASSWORD_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
SCAN_INTERVAL_SELECTOR = NumberSelector(
    NumberSelectorConfig(
        min=MIN_SCAN_INTERVAL,
        max=MAX_SCAN_INTERVAL,
        step=1,
        unit_of_measurement="s",
        mode=NumberSelectorMode.BOX,
    )
)

CREDENTIAL_KEYS = (CONF_USERNAME, CONF_PASSWORD, CONF_API_KEY)


def _user_schema(defaults: Mapping[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=defaults.get(CONF_HOST, vol.UNDEFINED)): str,
            vol.Required(CONF_SITE, default=defaults.get(CONF_SITE, DEFAULT_SITE)): str,
            vol.Required(CONF_AUTH_TYPE, default=defaults.get(CONF_AUTH_TYPE, AUTH_LOCAL_USER)): SelectSelector(
                SelectSelectorConfig(
                    options=list(AUTH_TYPES),
                    translation_key=CONF_AUTH_TYPE,
                    mode=SelectSelectorMode.LIST,
                )
            ),
            vol.Required(CONF_VERIFY_SSL, default=defaults.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)): bool,
            vol.Required(
                CONF_SCAN_INTERVAL, default=defaults.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
            ): SCAN_INTERVAL_SELECTOR,
        }
    )


def _credentials_schema(auth_type: str, defaults: Mapping[str, Any]) -> vol.Schema:
    if auth_type == AUTH_API_KEY:
        return vol.Schema({vol.Required(CONF_API_KEY): PASSWORD_SELECTOR})
    return vol.Schema(
        {
            vol.Required(CONF_USERNAME, default=defaults.get(CONF_USERNAME, vol.UNDEFINED)): str,
            vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
        }
    )


class UnifiWanSlaConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for UniFi WAN SLA Monitor."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the flow."""
        self._data: dict[str, Any] = {}

    async def _async_validate(self, data: Mapping[str, Any]) -> tuple[dict[str, str], str | None]:
        """Try to connect; return (errors, gateway_name)."""
        errors: dict[str, str] = {}
        session = async_get_clientsession(self.hass, verify_ssl=data[CONF_VERIFY_SSL])
        api = UnifiWanSlaApi(
            session,
            data[CONF_HOST],
            data[CONF_SITE],
            data[CONF_AUTH_TYPE],
            username=data.get(CONF_USERNAME),
            password=data.get(CONF_PASSWORD),
            api_key=data.get(CONF_API_KEY),
        )
        try:
            return errors, await api.validate()
        except UnifiWanSlaAuthError:
            errors["base"] = "invalid_auth"
        except UnifiWanSlaSiteError:
            errors["base"] = "invalid_site"
        except UnifiWanSlaNoGatewayError:
            errors["base"] = "no_gateway"
        except UnifiWanSlaConnectionError as err:
            _LOGGER.debug("Connection to %s failed: %s", data[CONF_HOST], err)
            errors["base"] = "cannot_connect"
        except Exception:
            _LOGGER.exception("Unexpected error while validating UniFi connection")
            errors["base"] = "unknown"
        return errors, None

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Step 1: gateway address, site, auth type and polling."""
        if user_input is not None:
            user_input[CONF_HOST] = normalize_host(user_input[CONF_HOST])
            user_input[CONF_SITE] = user_input[CONF_SITE].strip() or DEFAULT_SITE
            user_input[CONF_SCAN_INTERVAL] = int(user_input[CONF_SCAN_INTERVAL])
            await self.async_set_unique_id(f"{user_input[CONF_HOST]}|{user_input[CONF_SITE]}".lower())
            self._abort_if_unique_id_configured()
            self._data = user_input
            if user_input[CONF_AUTH_TYPE] == AUTH_API_KEY:
                return await self.async_step_api_key()
            return await self.async_step_local_user()

        return self.async_show_form(step_id="user", data_schema=_user_schema(self._data))

    async def async_step_local_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Step 2a: local UniFi OS user credentials."""
        return await self._async_credentials_step("local_user", user_input)

    async def async_step_api_key(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Step 2b: UniFi API key."""
        return await self._async_credentials_step("api_key", user_input)

    async def _async_credentials_step(self, step_id: str, user_input: dict[str, Any] | None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            data = {**self._data, **user_input}
            errors, gateway_name = await self._async_validate(data)
            if not errors:
                return self.async_create_entry(
                    title=f"{gateway_name} ({data[CONF_HOST].split('://', 1)[-1]})",
                    data={k: v for k, v in data.items() if k != CONF_SCAN_INTERVAL},
                    options={CONF_SCAN_INTERVAL: data[CONF_SCAN_INTERVAL]},
                )
        return self.async_show_form(
            step_id=step_id,
            data_schema=_credentials_schema(self._data[CONF_AUTH_TYPE], user_input or {}),
            errors=errors,
            description_placeholders={"host": self._data[CONF_HOST]},
        )

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """Start re-authentication when credentials stop working."""
        self._data = dict(entry_data)
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Ask for new credentials."""
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        if user_input is not None:
            data = {**entry.data, **user_input}
            errors, _ = await self._async_validate(data)
            if not errors:
                return self.async_update_reload_and_abort(entry, data_updates=user_input)
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=_credentials_schema(entry.data[CONF_AUTH_TYPE], entry.data),
            errors=errors,
            description_placeholders={"host": entry.data[CONF_HOST]},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: Any) -> UnifiWanSlaOptionsFlow:
        """Return the options flow."""
        return UnifiWanSlaOptionsFlow()


class UnifiWanSlaOptionsFlow(OptionsFlow):
    """Options: polling interval."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Manage options."""
        if user_input is not None:
            return self.async_create_entry(data={CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL])})
        current = self.config_entry.options.get(
            CONF_SCAN_INTERVAL, self.config_entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        )
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema({vol.Required(CONF_SCAN_INTERVAL, default=current): SCAN_INTERVAL_SELECTOR}),
        )
