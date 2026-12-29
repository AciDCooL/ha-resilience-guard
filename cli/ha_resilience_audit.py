#!/usr/bin/env python3
"""Standalone CLI runner for HA Resilience Guard static checks."""

from __future__ import annotations

import argparse
import json
import os
import sys

# Import the shared auditor from custom_components
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "custom_components", "ha_resilience_guard"))

from auditor import scan_config_dir  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Home Assistant YAML config for restart & unavailable-state resilience."
    )
    parser.add_argument("config_dir", help="Path to Home Assistant /config directory")
    parser.add_argument(
        "--priority",
        choices=["ALL", "P0", "P1", "P2"],
        default="ALL",
        help="Filter findings by priority",
    )
    parser.add_argument("--json", action="store_true", help="Output raw JSON report")
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="Exit with code 1 if any error-severity finding is present",
    )
    args = parser.parse_args()

    report = scan_config_dir(args.config_dir)
    findings = report.findings
    if args.priority != "ALL":
        findings = [f for f in findings if f.priority == args.priority]

    if args.json:
        print(
            json.dumps(
                {
                    "generated_at": report.generated_at,
                    "scanned_automations": report.scanned_automations,
                    "scanned_templates": report.scanned_templates,
                    "counts_by_severity": report.counts_by_severity(),
                    "counts_by_priority": report.counts_by_priority(),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        sev = report.counts_by_severity()
        prio = report.counts_by_priority()
        print(
            f"HA Resilience Guard Audit | Automations: {report.scanned_automations} | "
            f"Templates: {report.scanned_templates}"
        )
        print(
            f"Total: {len(findings)} findings | Errors: {sev['error']}, Warnings: {sev['warning']} | "
            f"P0: {prio['P0']}, P1: {prio['P1']}, P2: {prio['P2']}\n"
        )
        grouped: dict[str, list] = {}
        for f in findings:
            grouped.setdefault(f.rule_id, []).append(f)
        for rule_id in sorted(grouped):
            items = grouped[rule_id]
            print(f"=== {rule_id} ({len(items)}) ===")
            for f in items:
                print(f"  [{f.priority}/{f.severity.upper()}] {f.file} :: {f.item_id}")
                print(f"    {f.message}")

    if args.fail_on_error and report.counts_by_severity().get("error", 0) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
