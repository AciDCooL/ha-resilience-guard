# HA Resilience Guard

A Spook-style custom integration for Home Assistant that continuously audits your automations, template sensors, and post-restart runtime behavior for **`unavailable` / `unknown` state transitions and Home Assistant restart fragility** — surfacing actionable issues directly in **Settings → System → Repairs**.

## Why?

Home Assistant does not persist state for standard template sensors, running `delay:` / `wait_for_trigger:` blocks, or `for:` timers across restarts and `template/reload`. During startup, entities briefly drop to `unavailable`, `unknown`, `off`, or `0`, causing:
- False-positive notifications (e.g. *"Service healthy again"* right after a restart)
- Zero-spikes in History and false meter resets in the Energy Dashboard
- Unintended `default:` fallback actions on hardware controllers (ESS, EV chargers, HVAC, heating)
- Stuck automations when a restart interrupts a long `delay:`

## What It Checks

### Static Configuration Rules
| Rule | Severity | Priority | Description |
|---|---|---|---|
| `TPL_01` | Error | P0 | Template `sensor` with `state_class` missing an `availability:` template |
| `TPL_02` | Warning | P1 | Template `binary_sensor` referenced by an automation missing `availability:` |
| `TPL_03` | Warning | P1 | Template `sensor` using `\| float(0)` / `\| int(0)` without `availability:` |
| `AUT_01` | Error / Warning | P0 / P2 | `state` trigger on non-`input_*` entity missing `from:` or `not_from:` (`unavailable`/`unknown`) guard |
| `AUT_02` | Warning | P1 | Notification/recovery automation (`off → on` or `on → off`) missing a startup or duration guard |
| `AUT_03` | Error | P0 | Hardware automation with `choose:` + `default:` branch lacking `unavailable`/`unknown` condition guards |
| `RST_01` | Warning | P2 | Long `delay:` (≥ 5 min) or `wait_for_trigger:` lost on restart (prefer `timer.*` with `restore: true`) |
| `RST_02` | Warning | P1 | Critical hardware/climate/energy controller automation without `homeassistant: start` or `time_pattern` reconciliation |

### Live Post-Restart Runtime Rules
| Rule | Severity | Priority | Description |
|---|---|---|---|
| `RUN_01` | Error | P0 | **Phantom startup trigger**: automation without a `homeassistant: start` trigger fired within the post-restart window |
| `RUN_02` | Warning | P1 | **Stuck unavailable**: entity referenced by automations is still `unavailable`/`unknown` after startup |

## Installation

### HACS (Custom Repository)
1. Open **HACS → Integrations → ⋮ → Custom repositories**.
2. Add `https://github.com/AciDCooL/ha-resilience-guard` with category **Integration**.
3. Download **HA Resilience Guard** and restart Home Assistant.
4. Go to **Settings → Devices & Services → Add Integration → HA Resilience Guard**.

### Ignoring Intentional Exceptions
- **Inline YAML comment** on or directly above an automation/sensor:
  ```yaml
  # resilience-ignore: AUT_01,RST_01
  - id: my_intentional_automation
  ```
- **Central ignore file** (`/config/resilience_ignore.yaml`):
  ```yaml
  ignore_entities:
    - light.lamp_plafond_gang
  ignore_rules:
    - RST_01
  ignore_items:
    - "AUT_01:christmas_lights_smart_schedule"
  ```

## Standalone CLI

Run the exact same static audit from the command line without restarting Home Assistant:
```bash
python3 cli/ha_resilience_audit.py /path/to/ha/config
```
