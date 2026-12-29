"""HA Resilience Guard integration."""

from __future__ import annotations

from datetime import datetime, timezone
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED, Platform
from homeassistant.core import CoreState, Event, HomeAssistant, ServiceCall
from homeassistant.helpers.event import async_call_later

from .const import DOMAIN, SERVICE_RUN_AUDIT
from .coordinator import ResilienceGuardCoordinator

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.BINARY_SENSOR]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up HA Resilience Guard from a config entry."""
    coordinator = ResilienceGuardCoordinator(hass, entry)
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator

    await coordinator.async_config_entry_first_refresh()
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    unsub_callbacks = []

    def _schedule_post_restart_check(_event: Event | None = None) -> None:
        coordinator.started_at = datetime.now(timezone.utc)
        delay = coordinator.startup_delay

        async def _run(_now) -> None:
            await coordinator.async_run_post_restart_checks()

        unsub_callbacks.append(async_call_later(hass, delay, _run))

    if hass.state is CoreState.running:
        # Integration loaded after HA already started — run runtime check after a short grace period
        async def _run_soon(_now) -> None:
            await coordinator.async_run_post_restart_checks()

        unsub_callbacks.append(async_call_later(hass, 15, _run_soon))
    else:
        unsub_callbacks.append(
            hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _schedule_post_restart_check)
        )

    async def _on_reload(_event: Event) -> None:
        await coordinator.async_request_refresh()

    for reload_event in ("automation_reloaded", "event_template_reloaded"):
        unsub_callbacks.append(hass.bus.async_listen(reload_event, _on_reload))

    async def _handle_run_audit(_call: ServiceCall) -> None:
        await coordinator.async_run_post_restart_checks()

    if not hass.services.has_service(DOMAIN, SERVICE_RUN_AUDIT):
        hass.services.async_register(DOMAIN, SERVICE_RUN_AUDIT, _handle_run_audit)

    entry.async_on_unload(entry.add_update_listener(_async_reload_entry))
    for unsub in unsub_callbacks:
        entry.async_on_unload(unsub)

    return True


async def _async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload config entry when options change."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        coordinator: ResilienceGuardCoordinator | None = hass.data.get(DOMAIN, {}).pop(
            entry.entry_id, None
        )
        if coordinator is not None:
            coordinator.clear_all_repairs()
        if not hass.data.get(DOMAIN):
            hass.services.async_remove(DOMAIN, SERVICE_RUN_AUDIT)
    return unload_ok
