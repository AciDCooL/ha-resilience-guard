"""Config flow and options flow for HA Resilience Guard."""

from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult

from .const import (
    CONF_IGNORE_ENTITIES,
    CONF_REPAIR_MODE,
    CONF_SCAN_INTERVAL_HOURS,
    CONF_STARTUP_DELAY,
    DEFAULT_IGNORE_ENTITIES,
    DEFAULT_REPAIR_MODE,
    DEFAULT_SCAN_INTERVAL_HOURS,
    DEFAULT_STARTUP_DELAY,
    DOMAIN,
    NAME,
    REPAIR_MODES,
)


def _build_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(
                CONF_REPAIR_MODE,
                default=defaults.get(CONF_REPAIR_MODE, DEFAULT_REPAIR_MODE),
            ): vol.In(REPAIR_MODES),
            vol.Required(
                CONF_STARTUP_DELAY,
                default=defaults.get(CONF_STARTUP_DELAY, DEFAULT_STARTUP_DELAY),
            ): vol.All(vol.Coerce(int), vol.Range(min=30, max=900)),
            vol.Required(
                CONF_SCAN_INTERVAL_HOURS,
                default=defaults.get(CONF_SCAN_INTERVAL_HOURS, DEFAULT_SCAN_INTERVAL_HOURS),
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=168)),
            vol.Optional(
                CONF_IGNORE_ENTITIES,
                default=defaults.get(CONF_IGNORE_ENTITIES, DEFAULT_IGNORE_ENTITIES),
            ): str,
        }
    )


class ResilienceGuardConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for HA Resilience Guard."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")

        if user_input is not None:
            return self.async_create_entry(title=NAME, data=user_input)

        return self.async_show_form(
            step_id="user",
            data_schema=_build_schema({}),
        )

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> ResilienceGuardOptionsFlow:
        return ResilienceGuardOptionsFlow(config_entry)


class ResilienceGuardOptionsFlow(config_entries.OptionsFlow):
    """Handle options for HA Resilience Guard."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._config_entry = config_entry

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> FlowResult:
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)

        merged = {**self._config_entry.data, **self._config_entry.options}
        return self.async_show_form(
            step_id="init",
            data_schema=_build_schema(merged),
        )
