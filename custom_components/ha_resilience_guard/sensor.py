"""Sensor platform for HA Resilience Guard."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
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
    async_add_entities([ResilienceGuardIssuesSensor(coordinator, entry)])


class ResilienceGuardIssuesSensor(
    CoordinatorEntity[ResilienceGuardCoordinator], SensorEntity
):
    """Sensor reporting total resilience findings and breakdown."""

    _attr_has_entity_name = True
    _attr_name = "Issues"
    _attr_icon = "mdi:shield-alert-outline"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(
        self, coordinator: ResilienceGuardCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_issues"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, entry.entry_id)},
            "name": "HA Resilience Guard",
            "manufacturer": "AciDCooL",
            "model": "Resilience & Restart Auditor",
        }

    @property
    def native_value(self) -> int:
        if not self.coordinator.data:
            return 0
        return len(self.coordinator.data.findings)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        report = self.coordinator.data
        if not report:
            return {}
        by_rule = {k: len(v) for k, v in report.by_rule().items()}
        sev = report.counts_by_severity()
        prio = report.counts_by_priority()
        return {
            "last_audit": report.generated_at,
            "repair_mode": self.coordinator.repair_mode,
            "scanned_automations": report.scanned_automations,
            "scanned_templates": report.scanned_templates,
            "errors": sev.get("error", 0),
            "warnings": sev.get("warning", 0),
            "p0_count": prio.get("P0", 0),
            "p1_count": prio.get("P1", 0),
            "p2_count": prio.get("P2", 0),
            "by_rule": by_rule,
            "top_issues": [
                {
                    "rule": f.rule_id,
                    "priority": f.priority,
                    "severity": f.severity,
                    "item": f.item_id,
                    "file": f.file,
                    "message": f.message,
                }
                for f in report.findings[:25]
            ],
        }
