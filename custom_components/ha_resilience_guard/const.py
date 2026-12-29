"""Constants for HA Resilience Guard."""

DOMAIN = "ha_resilience_guard"
NAME = "HA Resilience Guard"
VERSION = "0.1.0"

CONF_REPAIR_MODE = "repair_mode"
CONF_STARTUP_DELAY = "startup_delay"
CONF_SCAN_INTERVAL_HOURS = "scan_interval_hours"
CONF_IGNORE_ENTITIES = "ignore_entities"

REPAIR_MODE_GROUPED = "grouped"
REPAIR_MODE_CRITICAL_ONLY = "critical_only"
REPAIR_MODE_PER_ISSUE = "per_issue"

REPAIR_MODES = [
    REPAIR_MODE_GROUPED,
    REPAIR_MODE_CRITICAL_ONLY,
    REPAIR_MODE_PER_ISSUE,
]

DEFAULT_REPAIR_MODE = REPAIR_MODE_CRITICAL_ONLY
DEFAULT_STARTUP_DELAY = 180  # seconds after HA start
DEFAULT_SCAN_INTERVAL_HOURS = 12
DEFAULT_IGNORE_ENTITIES = ""

SERVICE_RUN_AUDIT = "run_audit"

ALL_RULE_IDS = (
    "TPL_01",
    "TPL_02",
    "TPL_03",
    "AUT_01",
    "AUT_02",
    "AUT_03",
    "RST_01",
    "RST_02",
    "RUN_01",
    "RUN_02",
)
