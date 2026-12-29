"""Pure-Python static and runtime resilience auditor for Home Assistant."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import glob
import os
import re
from typing import Any

import yaml

# Domains/keywords considered hardware or critical controllers
HARDWARE_KEYWORDS = (
    "victron",
    "evcs",
    "airco",
    "heating",
    "verwarming",
    "boiler",
    "pomp",
    "laadpaal",
    "emhass",
    "e_vitara",
    "climate.",
    "water_heater.",
)

HARDWARE_ACTION_DOMAINS = (
    "climate.",
    "switch.",
    "number.",
    "select.",
    "fan.",
    "cover.",
    "water_heater.",
    "modbus.",
)

SKIP_DIR_NAMES = {
    ".storage",
    ".git",
    "custom_components",
    "blueprints",
    "deps",
    "tts",
    "www",
    "__pycache__",
    "zigbee2mqtt",
}

ENTITY_REF_RE = re.compile(
    r"\b((?:binary_sensor|sensor|switch|climate|light|input_boolean|input_number|"
    r"input_select|input_datetime|person|device_tracker|number|select|fan|cover)\.[a-z0-9_]+)\b"
)
FLOAT_ZERO_RE = re.compile(r"\|\s*(?:float|int)\s*\(\s*0(?:\.0)?\s*\)")
IGNORE_COMMENT_RE = re.compile(r"#\s*resilience-ignore\s*:\s*([A-Za-z0-9_,\s]+)")


class _HASafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that tolerates Home Assistant custom tags."""


def _ha_tag_constructor(loader: yaml.Loader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return f"!{tag_suffix}:{loader.construct_scalar(node)}"
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


for _tag in (
    "!include",
    "!include_dir_list",
    "!include_dir_named",
    "!include_dir_merge_list",
    "!include_dir_merge_named",
    "!secret",
    "!env_var",
    "!input",
):
    _HASafeLoader.add_constructor(
        _tag,
        lambda loader, node, t=_tag[1:]: _ha_tag_constructor(loader, t, node),
    )


@dataclass(slots=True)
class AuditFinding:
    """Single resilience finding."""

    rule_id: str
    severity: str  # "error" | "warning"
    priority: str  # "P0" | "P1" | "P2"
    item_id: str
    file: str
    message: str
    suggestion: str
    source: str = "static"  # "static" | "runtime"

    @property
    def unique_key(self) -> str:
        return f"{self.rule_id}:{self.item_id}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuditReport:
    """Aggregated audit report."""

    generated_at: str
    scanned_automations: int = 0
    scanned_templates: int = 0
    findings: list[AuditFinding] = field(default_factory=list)
    automations_with_start_trigger: set[str] = field(default_factory=set)
    referenced_entities: set[str] = field(default_factory=set)

    def by_rule(self) -> dict[str, list[AuditFinding]]:
        grouped: dict[str, list[AuditFinding]] = {}
        for f in self.findings:
            grouped.setdefault(f.rule_id, []).append(f)
        return grouped

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"error": 0, "warning": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def counts_by_priority(self) -> dict[str, int]:
        counts = {"P0": 0, "P1": 0, "P2": 0}
        for f in self.findings:
            counts[f.priority] = counts.get(f.priority, 0) + 1
        return counts


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")


def _safe_int(val: Any) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return 0


def _parse_delay_seconds(delay: Any) -> int:
    if isinstance(delay, (int, float)):
        return int(delay)
    if isinstance(delay, str):
        parts = delay.strip().split(":")
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2])
        if len(parts) == 2 and all(p.isdigit() for p in parts):
            return int(parts[0]) * 60 + int(parts[1])
        if delay.strip().isdigit():
            return int(delay.strip())
    if isinstance(delay, dict):
        return (
            _safe_int(delay.get("hours")) * 3600
            + _safe_int(delay.get("minutes")) * 60
            + _safe_int(delay.get("seconds"))
        )
    return 0


def _collect_inline_ignores(file_path: str) -> dict[str, set[str]]:
    """Parse '# resilience-ignore: RULE1,RULE2' comments mapped to following id/name/unique_id."""
    ignores: dict[str, set[str]] = {}
    try:
        with open(file_path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return ignores

    pending: set[str] = set()
    pending_ttl = 0
    for line in lines:
        m = IGNORE_COMMENT_RE.search(line)
        if m:
            tokens = {t.strip().upper() for t in m.group(1).split(",") if t.strip()}
            pending.update(tokens)
            pending_ttl = 4
            continue
        if pending:
            key_match = re.search(
                r"^\s*-?\s*(?:id|alias|unique_id|name)\s*:\s*['\"]?([^'\"#\n]+)", line
            )
            if key_match:
                ident = key_match.group(1).strip()
                ignores.setdefault(ident, set()).update(pending)
                ignores.setdefault(_slugify(ident), set()).update(pending)
                # Also allow next line's unique_id/name in the same block to inherit
                pending_ttl -= 1
                if pending_ttl <= 0:
                    pending = set()
            elif line.strip() and not line.strip().startswith("#"):
                pending_ttl -= 1
                if pending_ttl <= 0:
                    pending = set()
    return ignores


def _load_ignore_config(config_dir: str, extra_ignore_entities: set[str] | None = None) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {
        "rules": set(),
        "entities": set(extra_ignore_entities or set()),
        "items": set(),
    }
    ignore_path = os.path.join(config_dir, "resilience_ignore.yaml")
    if not os.path.isfile(ignore_path):
        return result
    try:
        with open(ignore_path, encoding="utf-8") as fh:
            data = yaml.load(fh, Loader=_HASafeLoader) or {}
    except Exception:
        return result
    if isinstance(data, dict):
        result["rules"].update(str(x).upper() for x in _as_list(data.get("ignore_rules")))
        result["entities"].update(str(x) for x in _as_list(data.get("ignore_entities")))
        result["items"].update(str(x) for x in _as_list(data.get("ignore_items")))
    return result


def _is_ignored(
    rule_id: str,
    item_id: str,
    inline_ignores: dict[str, set[str]],
    global_ignores: dict[str, set[str]],
) -> bool:
    if rule_id in global_ignores["rules"] or "ALL" in global_ignores["rules"]:
        return True
    if f"{rule_id}:{item_id}" in global_ignores["items"]:
        return True
    if item_id in global_ignores["entities"]:
        return True
    item_rules = inline_ignores.get(item_id) or inline_ignores.get(_slugify(item_id)) or set()
    return rule_id in item_rules or "ALL" in item_rules


def _discover_yaml_files(config_dir: str) -> tuple[list[str], list[str], list[str]]:
    """Discover automation, template, and package YAML files under config_dir."""
    auto_files: list[str] = []
    tmpl_files: list[str] = []
    pkg_files: list[str] = []

    def _valid(path: str) -> bool:
        base = os.path.basename(path)
        if ".bak" in base or base.endswith((".old", ".disabled")):
            return False
        parts = set(os.path.relpath(path, config_dir).split(os.sep))
        return not (parts & SKIP_DIR_NAMES)

    root_auto = os.path.join(config_dir, "automations.yaml")
    if os.path.isfile(root_auto):
        auto_files.append(root_auto)

    for pattern in (
        os.path.join(config_dir, "configurations", "automations", "**", "*.yaml"),
        os.path.join(config_dir, "automations", "**", "*.yaml"),
    ):
        for p in sorted(glob.glob(pattern, recursive=True)):
            if _valid(p) and p not in auto_files:
                auto_files.append(p)

    root_tmpl = os.path.join(config_dir, "templates.yaml")
    if os.path.isfile(root_tmpl):
        tmpl_files.append(root_tmpl)

    for pattern in (
        os.path.join(config_dir, "configurations", "template", "**", "*.yaml"),
        os.path.join(config_dir, "templates", "**", "*.yaml"),
    ):
        for p in sorted(glob.glob(pattern, recursive=True)):
            if _valid(p) and p not in tmpl_files:
                tmpl_files.append(p)

    for pattern in (
        os.path.join(config_dir, "configurations", "packages", "**", "*.yaml"),
        os.path.join(config_dir, "packages", "**", "*.yaml"),
    ):
        for p in sorted(glob.glob(pattern, recursive=True)):
            if _valid(p) and p not in pkg_files:
                pkg_files.append(p)

    return auto_files, tmpl_files, pkg_files


def _extract_package_sections(data: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract automation lists and template blocks from a Home Assistant package dict."""
    autos: list[dict[str, Any]] = []
    tmpls: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return autos, tmpls

    def _collect(mapping: dict[str, Any]) -> None:
        for key, val in mapping.items():
            if key == "automation" or key.startswith("automation "):
                autos.extend(a for a in _as_list(val) if isinstance(a, dict))
            elif key == "template" or key.startswith("template "):
                tmpls.extend(t for t in _as_list(val) if isinstance(t, dict))
            elif isinstance(val, dict):
                _collect(val)

    _collect(data)
    return autos, tmpls


def _walk_actions(actions: Any) -> list[dict[str, Any]]:
    """Flatten nested choose/if/repeat action blocks."""
    found: list[dict[str, Any]] = []
    for act in _as_list(actions):
        if not isinstance(act, dict):
            continue
        found.append(act)
        for choice in _as_list(act.get("choose")):
            if isinstance(choice, dict):
                found.extend(_walk_actions(choice.get("sequence")))
        found.extend(_walk_actions(act.get("default")))
        found.extend(_walk_actions(act.get("then")))
        found.extend(_walk_actions(act.get("else")))
        if isinstance(act.get("repeat"), dict):
            found.extend(_walk_actions(act["repeat"].get("sequence")))
    return found


def _is_hardware_automation(file_name: str, auto: dict[str, Any], flat_actions: list[dict[str, Any]]) -> bool:
    blob = f"{file_name} {auto.get('id', '')} {auto.get('alias', '')}".lower()
    if any(k in blob for k in HARDWARE_KEYWORDS):
        return True
    for act in flat_actions:
        svc = str(act.get("action") or act.get("service") or "").lower()
        if any(svc.startswith(dom) for dom in HARDWARE_ACTION_DOMAINS):
            return True
    return False


def _has_notify_action(flat_actions: list[dict[str, Any]]) -> bool:
    for act in flat_actions:
        svc = str(act.get("action") or act.get("service") or "").lower()
        if svc.startswith("notify."):
            return True
    return False


def _conditions_text(auto: dict[str, Any]) -> str:
    conds = auto.get("condition") or auto.get("conditions") or []
    return yaml.safe_dump(conds, sort_keys=False).lower() if conds else ""


def scan_config_dir(
    config_dir: str,
    extra_ignore_entities: set[str] | None = None,
) -> AuditReport:
    """Run all static resilience rules against a Home Assistant config directory."""
    report = AuditReport(generated_at=datetime.now(timezone.utc).isoformat())
    global_ignores = _load_ignore_config(config_dir, extra_ignore_entities)
    auto_files, tmpl_files, pkg_files = _discover_yaml_files(config_dir)

    # Track binary_sensors referenced in automations so TPL_02 focuses on active ones
    referenced_binary_sensors: set[str] = set()

    # Collect (rel_file, inline_ignores, automations_list) from both automation files and packages
    auto_sources: list[tuple[str, dict[str, set[str]], list[dict[str, Any]]]] = []
    tmpl_sources: list[tuple[str, dict[str, set[str]], list[dict[str, Any]]]] = []

    for fpath in auto_files:
        rel_file = os.path.relpath(fpath, config_dir)
        inline_ignores = _collect_inline_ignores(fpath)
        try:
            with open(fpath, encoding="utf-8") as fh:
                raw_text = fh.read()
                data = yaml.load(raw_text, Loader=_HASafeLoader) or []
        except Exception:
            continue
        if isinstance(data, list):
            for m in ENTITY_REF_RE.finditer(raw_text):
                ent = m.group(1)
                report.referenced_entities.add(ent)
                if ent.startswith("binary_sensor."):
                    referenced_binary_sensors.add(ent)
            auto_sources.append((rel_file, inline_ignores, [a for a in data if isinstance(a, dict)]))

    for fpath in tmpl_files:
        rel_file = os.path.relpath(fpath, config_dir)
        inline_ignores = _collect_inline_ignores(fpath)
        try:
            with open(fpath, encoding="utf-8") as fh:
                data = yaml.load(fh, Loader=_HASafeLoader) or []
        except Exception:
            continue
        if isinstance(data, list):
            tmpl_sources.append((rel_file, inline_ignores, [b for b in data if isinstance(b, dict)]))

    for fpath in pkg_files:
        rel_file = os.path.relpath(fpath, config_dir)
        inline_ignores = _collect_inline_ignores(fpath)
        try:
            with open(fpath, encoding="utf-8") as fh:
                raw_text = fh.read()
                data = yaml.load(raw_text, Loader=_HASafeLoader) or {}
        except Exception:
            continue
        pkg_autos, pkg_tmpls = _extract_package_sections(data)
        if pkg_autos:
            for m in ENTITY_REF_RE.finditer(raw_text):
                ent = m.group(1)
                report.referenced_entities.add(ent)
                if ent.startswith("binary_sensor."):
                    referenced_binary_sensors.add(ent)
            auto_sources.append((rel_file, inline_ignores, pkg_autos))
        if pkg_tmpls:
            tmpl_sources.append((rel_file, inline_ignores, pkg_tmpls))

    # Pass 1: Scan automations
    for rel_file, inline_ignores, data in auto_sources:
        for auto in data:
            report.scanned_automations += 1
            aid = str(auto.get("id") or auto.get("alias") or "unnamed")
            alias = str(auto.get("alias") or aid)
            # Blueprints frequently register internal homeassistant:start triggers
            if "use_blueprint" in auto:
                report.automations_with_start_trigger.add(aid)
                report.automations_with_start_trigger.add(_slugify(alias))
                continue
            triggers = _as_list(auto.get("trigger") or auto.get("triggers"))
            flat_actions = _walk_actions(auto.get("action") or auto.get("actions"))
            is_hw = _is_hardware_automation(os.path.basename(rel_file), auto, flat_actions)
            has_notify = _has_notify_action(flat_actions)
            cond_text = _conditions_text(auto)

            has_start_or_periodic = False
            all_state_triggers_guarded = True
            has_physical_motion_trigger = False
            has_state_trigger = False
            aut01_entities: list[str] = []
            aut02_entities: list[str] = []

            for trig in triggers:
                if not isinstance(trig, dict):
                    continue
                plat = str(trig.get("platform") or trig.get("trigger") or "")
                if (plat == "homeassistant" and trig.get("event") == "start") or plat == "event":
                    if plat == "homeassistant":
                        has_start_or_periodic = True
                    report.automations_with_start_trigger.add(aid)
                    report.automations_with_start_trigger.add(_slugify(alias))
                if plat == "time_pattern":
                    has_start_or_periodic = True

                if plat == "state":
                    has_state_trigger = True
                    entities = [str(e) for e in _as_list(trig.get("entity_id")) if e]
                    nf = {str(x) for x in _as_list(trig.get("not_from"))}
                    fr = trig.get("from")
                    to = trig.get("to")

                    if any(
                        any(k in e.lower() for k in ("motion", "pir", "occupancy", "beweging", "door", "deur", "button", "knop"))
                        for e in entities
                    ):
                        has_physical_motion_trigger = True

                    non_input = [e for e in entities if not e.startswith("input_")]
                    if non_input and fr is None and not ({"unavailable", "unknown"} <= nf):
                        all_state_triggers_guarded = False
                        if "trigger.from_state" not in cond_text or "unavailable" not in cond_text:
                            aut01_entities.extend(non_input)

                    if (
                        has_notify
                        and non_input
                        and ((fr == "off" and to == "on") or (fr == "on" and to == "off"))
                    ):
                        has_startup_guard = any(
                            k in cond_text
                            for k in ("last_changed", "uptime", "unavailable", "from_state")
                        )
                        if not has_startup_guard:
                            aut02_entities.extend(non_input)

            # Exclude physical motion/door/button automations or fully guarded non-notify automations from RUN_01 noise
            if (has_physical_motion_trigger and not has_notify) or (
                has_state_trigger and all_state_triggers_guarded and not has_notify
            ):
                report.automations_with_start_trigger.add(aid)
                report.automations_with_start_trigger.add(_slugify(alias))

            # AUT_01
            if aut01_entities and not _is_ignored("AUT_01", aid, inline_ignores, global_ignores):
                sev = "error" if (is_hw or has_notify) else "warning"
                prio = "P0" if is_hw else ("P1" if has_notify else "P2")
                sample = ", ".join(sorted(set(aut01_entities))[:4])
                report.findings.append(
                    AuditFinding(
                        rule_id="AUT_01",
                        severity=sev,
                        priority=prio,
                        item_id=aid,
                        file=rel_file,
                        message=f"'{alias}' has state trigger(s) without unavailable/unknown guard ({sample}).",
                        suggestion="Add `not_from: ['unavailable', 'unknown']` (and `not_to:` where applicable) on state triggers.",
                    )
                )

            # AUT_02
            if aut02_entities and not _is_ignored("AUT_02", aid, inline_ignores, global_ignores):
                sample = ", ".join(sorted(set(aut02_entities))[:3])
                report.findings.append(
                    AuditFinding(
                        rule_id="AUT_02",
                        severity="warning",
                        priority="P1",
                        item_id=aid,
                        file=rel_file,
                        message=f"'{alias}' sends a notification on off/on transition ({sample}) without a startup or duration guard.",
                        suggestion="Check `(as_timestamp(trigger.to_state.last_changed) - as_timestamp(trigger.from_state.last_changed)) >= <seconds>` or HA uptime.",
                    )
                )

            # AUT_03: hardware automation with choose+default lacking unavailable guard
            has_choose_default = any(
                isinstance(a.get("choose"), list) and a.get("default") is not None
                for a in flat_actions
            )
            if (
                is_hw
                and has_choose_default
                and "unavailable" not in cond_text
                and not _is_ignored("AUT_03", aid, inline_ignores, global_ignores)
            ):
                report.findings.append(
                    AuditFinding(
                        rule_id="AUT_03",
                        severity="error",
                        priority="P0",
                        item_id=aid,
                        file=rel_file,
                        message=f"Hardware automation '{alias}' uses choose/default without guarding against unavailable/unknown states in conditions.",
                        suggestion="Add a template condition verifying critical sensors are `not in ['unavailable', 'unknown']` so reloads cannot trip the default branch.",
                    )
                )

            # RST_01: long delay (>= 5 min) or wait_for_trigger
            long_delays = [
                _parse_delay_seconds(a["delay"])
                for a in flat_actions
                if "delay" in a and _parse_delay_seconds(a["delay"]) >= 300
            ]
            has_wait = any("wait_for_trigger" in a for a in flat_actions)
            if (long_delays or has_wait) and not _is_ignored("RST_01", aid, inline_ignores, global_ignores):
                detail = (
                    f"delay up to {max(long_delays) // 60} min"
                    if long_delays
                    else "wait_for_trigger"
                )
                report.findings.append(
                    AuditFinding(
                        rule_id="RST_01",
                        severity="warning",
                        priority="P2",
                        item_id=aid,
                        file=rel_file,
                        message=f"'{alias}' uses {detail}, which is lost if Home Assistant restarts mid-run.",
                        suggestion="Replace with a `timer.*` (`restore: true`) or `input_datetime` + startup reconciliation.",
                    )
                )

            # RST_02: hardware controller without homeassistant:start or time_pattern
            if (
                is_hw
                and not has_start_or_periodic
                and not _is_ignored("RST_02", aid, inline_ignores, global_ignores)
            ):
                report.findings.append(
                    AuditFinding(
                        rule_id="RST_02",
                        severity="warning",
                        priority="P1",
                        item_id=aid,
                        file=rel_file,
                        message=f"Hardware controller '{alias}' has no `homeassistant: start` or `time_pattern` trigger to reconcile state after a restart.",
                        suggestion="Add a `homeassistant` `start` trigger (or periodic `time_pattern`) if this automation enforces persistent hardware state.",
                    )
                )

    # Pass 2: Scan template sensors and binary_sensors
    for rel_file, inline_ignores, data in tmpl_sources:
        for blk in data:
            if not isinstance(blk, dict):
                continue
            for sensor in _as_list(blk.get("sensor")):
                if not isinstance(sensor, dict):
                    continue
                report.scanned_templates += 1
                name = str(sensor.get("name") or sensor.get("unique_id") or "unnamed")
                sid = str(sensor.get("unique_id") or _slugify(name))
                has_avail = bool(sensor.get("availability"))
                state_tpl = str(sensor.get("state") or "")

                if (
                    sensor.get("state_class")
                    and not has_avail
                    and not _is_ignored("TPL_01", sid, inline_ignores, global_ignores)
                ):
                    report.findings.append(
                        AuditFinding(
                            rule_id="TPL_01",
                            severity="error",
                            priority="P0",
                            item_id=sid,
                            file=rel_file,
                            message=f"Template sensor '{name}' has state_class '{sensor.get('state_class')}' without an `availability:` template.",
                            suggestion="Add an `availability:` template checking `is_number(states('...'))` on upstream sensors to prevent 0-spikes on reload/restart.",
                        )
                    )
                elif (
                    not has_avail
                    and "states(" in state_tpl
                    and FLOAT_ZERO_RE.search(state_tpl)
                    and not _is_ignored("TPL_03", sid, inline_ignores, global_ignores)
                ):
                    report.findings.append(
                        AuditFinding(
                            rule_id="TPL_03",
                            severity="warning",
                            priority="P1",
                            item_id=sid,
                            file=rel_file,
                            message=f"Template sensor '{name}' uses `| float(0)`/`| int(0)` without an `availability:` guard.",
                            suggestion="Add an `availability:` check on upstream sensors so unavailable inputs don't silently compute as 0.",
                        )
                    )

            for bsensor in _as_list(blk.get("binary_sensor")):
                if not isinstance(bsensor, dict):
                    continue
                report.scanned_templates += 1
                name = str(bsensor.get("name") or bsensor.get("unique_id") or "unnamed")
                sid = str(bsensor.get("unique_id") or _slugify(name))
                entity_guess = f"binary_sensor.{_slugify(name)}"
                entity_uid_guess = f"binary_sensor.{_slugify(sid)}"
                is_used = (
                    entity_guess in referenced_binary_sensors
                    or entity_uid_guess in referenced_binary_sensors
                )
                if (
                    is_used
                    and not bsensor.get("availability")
                    and not _is_ignored("TPL_02", sid, inline_ignores, global_ignores)
                ):
                    report.findings.append(
                        AuditFinding(
                            rule_id="TPL_02",
                            severity="warning",
                            priority="P1",
                            item_id=sid,
                            file=rel_file,
                            message=f"Template binary_sensor '{name}' is used in automations but has no `availability:` template (may briefly evaluate to `off` on startup).",
                            suggestion="Add an `availability:` template checking upstream entities are not `unavailable`/`unknown`.",
                        )
                    )

    return report
