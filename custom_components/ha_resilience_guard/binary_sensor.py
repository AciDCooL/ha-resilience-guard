"""Binary sensor platform for HA Resilience Guard."""

from __future__ import annotations

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import ResilienceGuardCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: ResilienceGuardCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([ResilienceGuardProblemBinarySensor(coordinator, entry)])


class ResilienceGuardProblemBinarySensor(
    CoordinatorEntity[ResilienceGuardCoordinator], BinarySensorEntity
):
    """Binary sensor indicating whether critical (P0/error) resilience issues exist."""

    _attr_has_entity_name = True
    _attr_name = "Critical Problems"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_icon = "mdi:shield-check"

    def __init__(
        self, coordinator: ResilienceGuardCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_critical_problems"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, entry.entry_id)},
            "name": "HA Resilience Guard",
            "manufacturer": "AciDCooL",
            "model": "Resilience & Restart Auditor",
        }

    @property
    def is_on(self) -> bool:
        report = self.coordinator.data
        if not report:
            return False
        return report.counts_by_severity().get("error", 0) > 0
