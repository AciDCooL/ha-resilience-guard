"""DataUpdateCoordinator and Repairs sync for HA Resilience Guard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .auditor import AuditFinding, AuditReport, _load_ignore_config, scan_config_dir
from .const import (
    ALL_RULE_IDS,
    CONF_IGNORE_ENTITIES,
    CONF_REPAIR_MODE,
    CONF_SCAN_INTERVAL_HOURS,
    CONF_STARTUP_DELAY,
    DEFAULT_IGNORE_ENTITIES,
    DEFAULT_REPAIR_MODE,
    DEFAULT_SCAN_INTERVAL_HOURS,
    DEFAULT_STARTUP_DELAY,
    DOMAIN,
    REPAIR_MODE_CRITICAL_ONLY,
    REPAIR_MODE_PER_ISSUE,
)

_LOGGER = logging.getLogger(__name__)


class ResilienceGuardCoordinator(DataUpdateCoordinator[AuditReport]):
    """Coordinate static YAML audits, post-restart runtime checks, and Repairs."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.entry = entry
        self.started_at: datetime = datetime.now(timezone.utc)
        self._runtime_findings: list[AuditFinding] = []
        self._active_issue_ids: set[str] = set()

        hours = int(
            entry.options.get(
                CONF_SCAN_INTERVAL_HOURS,
                entry.data.get(CONF_SCAN_INTERVAL_HOURS, DEFAULT_SCAN_INTERVAL_HOURS),
            )
        )
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(hours=max(1, hours)),
        )

    @property
    def repair_mode(self) -> str:
        return str(
            self.entry.options.get(
                CONF_REPAIR_MODE,
                self.entry.data.get(CONF_REPAIR_MODE, DEFAULT_REPAIR_MODE),
            )
        )

    @property
    def startup_delay(self) -> int:
        return int(
            self.entry.options.get(
                CONF_STARTUP_DELAY,
                self.entry.data.get(CONF_STARTUP_DELAY, DEFAULT_STARTUP_DELAY),
            )
        )

    @property
    def extra_ignore_entities(self) -> set[str]:
        raw = str(
            self.entry.options.get(
                CONF_IGNORE_ENTITIES,
                self.entry.data.get(CONF_IGNORE_ENTITIES, DEFAULT_IGNORE_ENTITIES),
            )
        )
        return {x.strip() for x in raw.replace("\n", ",").split(",") if x.strip()}

    async def _async_update_data(self) -> AuditReport:
        """Run static scan in executor, merge live runtime findings, and sync Repairs."""
        config_dir = self.hass.config.config_dir
        report: AuditReport = await self.hass.async_add_executor_job(
            scan_config_dir, config_dir, self.extra_ignore_entities
        )
        # Auto-prune RUN_02 findings whose entities have since recovered
        if self._runtime_findings:
            pruned: list[AuditFinding] = []
            for f in self._runtime_findings:
                if f.rule_id == "RUN_02":
                    st = self.hass.states.get(f.item_id)
                    if st is None or st.state not in ("unavailable", "unknown"):
                        continue
                pruned.append(f)
            self._runtime_findings = pruned
            report.findings.extend(self._runtime_findings)
        self._sync_repairs(report)
        return report

    async def async_run_post_restart_checks(self) -> None:
        """Inspect live HA state after startup_delay to detect phantom triggers & stuck entities."""
        config_dir = self.hass.config.config_dir
        report = self.data or await self.hass.async_add_executor_job(
            scan_config_dir, config_dir, self.extra_ignore_entities
        )
        global_ignores = await self.hass.async_add_executor_job(
            _load_ignore_config, config_dir, self.extra_ignore_entities
        )

        runtime_findings: list[AuditFinding] = []
        now = datetime.now(timezone.utc)
        window_end = self.started_at + timedelta(seconds=self.startup_delay)

        # RUN_01: Detect automations without a homeassistant:start trigger that fired during startup
        if "RUN_01" not in global_ignores["rules"] and "ALL" not in global_ignores["rules"]:
            for state in self.hass.states.async_all("automation"):
                if state.entity_id in global_ignores["entities"]:
                    continue
                if f"RUN_01:{state.entity_id}" in global_ignores["items"]:
                    continue
                aid = str(state.attributes.get("id") or "")
                slug = state.entity_id.removeprefix("automation.")
                if (
                    aid in report.automations_with_start_trigger
                    or slug in report.automations_with_start_trigger
                ):
                    continue
                last_trig = state.attributes.get("last_triggered")
                if isinstance(last_trig, str):
                    try:
                        last_trig = datetime.fromisoformat(last_trig)
                    except ValueError:
                        last_trig = None
                if isinstance(last_trig, datetime):
                    if last_trig.tzinfo is None:
                        last_trig = last_trig.replace(tzinfo=timezone.utc)
                    if self.started_at <= last_trig <= min(now, window_end):
                        delta = int((last_trig - self.started_at).total_seconds())
                        runtime_findings.append(
                            AuditFinding(
                                rule_id="RUN_01",
                                severity="error",
                                priority="P0",
                                item_id=state.entity_id,
                                file="runtime",
                                message=(
                                    f"Automation '{state.name}' ({state.entity_id}) fired "
                                    f"{delta}s after Home Assistant started without a `homeassistant: start` trigger."
                                ),
                                suggestion=(
                                    "Add `not_from: ['unavailable', 'unknown']` on its triggers or add an `availability:` template to its upstream sensors."
                                ),
                                source="runtime",
                            )
                        )

        # RUN_02: Detect entities referenced by automations that are still unavailable/unknown
        if "RUN_02" not in global_ignores["rules"] and "ALL" not in global_ignores["rules"]:
            for ent_id in sorted(report.referenced_entities):
                if ent_id in global_ignores["entities"]:
                    continue
                if f"RUN_02:{ent_id}" in global_ignores["items"]:
                    continue
                st = self.hass.states.get(ent_id)
                if st is not None and st.state in ("unavailable", "unknown"):
                    runtime_findings.append(
                        AuditFinding(
                            rule_id="RUN_02",
                            severity="warning",
                            priority="P1",
                            item_id=ent_id,
                            file="runtime",
                            message=(
                                f"Entity `{ent_id}` is referenced in automations but is still `{st.state}` "
                                f"{self.startup_delay}s after startup."
                            ),
                            suggestion="Check the upstream integration or add this entity to `ignore_entities` if it is intentionally offline (e.g. physically switched off).",
                            source="runtime",
                        )
                    )

        self._runtime_findings = runtime_findings
        await self.async_request_refresh()

    def _sync_repairs(self, report: AuditReport) -> None:
        """Create/update/delete native Home Assistant Repairs based on repair_mode."""
        mode = self.repair_mode
        if mode == REPAIR_MODE_CRITICAL_ONLY:
            findings = [
                f for f in report.findings if f.priority == "P0" or f.source == "runtime"
            ]
        else:
            findings = list(report.findings)

        desired_ids: set[str] = set()

        if mode == REPAIR_MODE_PER_ISSUE:
            for f in findings:
                issue_id = f"{f.rule_id.lower()}_{f.item_id}".replace(".", "_").replace(" ", "_")[:120]
                desired_ids.add(issue_id)
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    issue_id,
                    is_fixable=False,
                    severity=(
                        ir.IssueSeverity.ERROR
                        if f.severity == "error"
                        else ir.IssueSeverity.WARNING
                    ),
                    translation_key=f"rule_{f.rule_id.lower()}",
                    translation_placeholders={
                        "count": "1",
                        "items": f"- `{f.item_id}` ({f.file}): {f.message}",
                    },
                )
        else:
            # Grouped mode (default for grouped & critical_only): 1 clean Repair per rule
            grouped: dict[str, list[AuditFinding]] = {}
            for f in findings:
                grouped.setdefault(f.rule_id, []).append(f)

            for rule_id, items in grouped.items():
                issue_id = f"rule_{rule_id.lower()}"
                desired_ids.add(issue_id)
                max_sev = (
                    ir.IssueSeverity.ERROR
                    if any(i.severity == "error" for i in items)
                    else ir.IssueSeverity.WARNING
                )
                lines = [
                    f"- `{i.item_id}` (`{i.file}`): {i.message}"
                    for i in items[:15]
                ]
                if len(items) > 15:
                    lines.append(f"- ... and {len(items) - 15} more (see `sensor.ha_resilience_guard_issues`)")
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    issue_id,
                    is_fixable=False,
                    severity=max_sev,
                    translation_key=f"rule_{rule_id.lower()}",
                    translation_placeholders={
                        "count": str(len(items)),
                        "items": "\n".join(lines),
                    },
                )

        # Clean up resolved Repairs
        known_rule_ids = {f"rule_{r.lower()}" for r in ALL_RULE_IDS}
        stale_ids = (self._active_issue_ids | known_rule_ids) - desired_ids
        for old_id in stale_ids:
            ir.async_delete_issue(self.hass, DOMAIN, old_id)

        self._active_issue_ids = desired_ids

    def clear_all_repairs(self) -> None:
        """Delete all Repairs created by this integration on unload."""
        known_rule_ids = {f"rule_{r.lower()}" for r in ALL_RULE_IDS}
        for issue_id in self._active_issue_ids | known_rule_ids:
            ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        self._active_issue_ids.clear()
