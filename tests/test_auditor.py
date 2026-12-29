"""Unit tests for HA Resilience Guard static auditor."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "custom_components", "ha_resilience_guard"))

from auditor import scan_config_dir  # noqa: E402


class TestAuditor(unittest.TestCase):
    def _run_with_files(self, files: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, content in files.items():
                full = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(content)
            return scan_config_dir(tmp)

    def test_detects_tpl_01_and_tpl_02(self) -> None:
        report = self._run_with_files(
            {
                "configurations/automations/test.yaml": """
- id: test_notify
  alias: "Test Notify"
  trigger:
    - platform: state
      entity_id: binary_sensor.service_ok
      from: "off"
      to: "on"
  action:
    - action: notify.phone
      data:
        message: "OK"
""",
                "configurations/template/test.yaml": """
- sensor:
    - name: "Power Total"
      unique_id: power_total
      state_class: measurement
      state: "{{ states('sensor.raw_w') | float(0) }}"
- binary_sensor:
    - name: "Service OK"
      unique_id: service_ok
      state: "{{ is_state('sensor.raw_w', '10') }}"
""",
            }
        )
        rules = {f.rule_id for f in report.findings}
        self.assertIn("TPL_01", rules)
        self.assertIn("TPL_02", rules)
        self.assertIn("AUT_02", rules)

    def test_inline_ignore_and_guards_pass(self) -> None:
        report = self._run_with_files(
            {
                "configurations/automations/safe.yaml": """
- id: safe_auto
  alias: "Safe Controller"
  trigger:
    - platform: homeassistant
      event: start
    - platform: state
      entity_id: sensor.temp
      not_from: ["unavailable", "unknown"]
  condition:
    - condition: template
      value_template: "{{ states('sensor.temp') not in ['unavailable', 'unknown'] }}"
  action:
    - choose:
        - conditions: []
          sequence:
            - action: climate.turn_on
      default:
        - action: climate.turn_off
""",
                "configurations/template/safe.yaml": """
# resilience-ignore: TPL_01,TPL_03
- sensor:
    - name: "Ignored Sensor"
      unique_id: ignored_sensor
      state_class: measurement
      state: "{{ states('sensor.x') | float(0) }}"
""",
            }
        )
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
