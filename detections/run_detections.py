"""CLI to run Milestone 3 detections with idempotent alert storage."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

DETECTIONS_DIR = Path(__file__).resolve().parent
REPO_ROOT = DETECTIONS_DIR.parent
if str(DETECTIONS_DIR) not in sys.path:
    sys.path.insert(0, str(DETECTIONS_DIR))

from engine import load_asset_index, load_policy, merge_alerts, run_detections  # noqa: E402


def _load_events(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return list(data.get("events", []))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OT/ICS detections over normalized telemetry.")
    parser.add_argument(
        "--input",
        type=Path,
        default=REPO_ROOT / "fixtures" / "synthetic_modbus_events.json",
        help="Path to normalized or synthetic fixture JSON dataset.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "detections" / "output" / "alerts.json",
        help="Idempotent alert store output JSON path.",
    )
    parser.add_argument(
        "--reset-output",
        action="store_true",
        help="Clear existing alert output store before writing new alerts.",
    )
    args = parser.parse_args(argv)

    asset_index = load_asset_index(REPO_ROOT / "config" / "assets.json")
    policy = load_policy(REPO_ROOT / "config" / "policy.json")
    events = _load_events(args.input)

    new_alerts = run_detections(events, policy, asset_index)

    existing_alerts: list[dict[str, Any]] = []
    if args.output.exists() and not args.reset_output:
        with args.output.open("r", encoding="utf-8") as handle:
            existing_alerts = list(json.load(handle).get("alerts", []))

    final_alerts = merge_alerts(existing_alerts, new_alerts)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        json.dump(
            {
                "timezone": "UTC",
                "alert_count": len(final_alerts),
                "alerts": final_alerts,
            },
            handle,
            indent=2,
        )

    print(f"Input Events      : {len(events)}")
    print(f"Alerts Generated  : {len(new_alerts)}")
    print(f"Total Stored Alerts (post-dedup): {len(final_alerts)}")
    print(f"Output Path       : {args.output}")
    print("\nAlert Summary:")
    for alert in final_alerts:
        techniques = ", ".join(m["technique_id"] for m in alert["mitre_ics"])
        print(
            f"  - [{alert['alert_id']}] {alert['timestamp']} | {alert['rule_id']} | "
            f"src={alert['source_ip']} -> plc={alert['affected_plc_ip']} | "
            f"origin={alert['telemetry_origin']} ({alert['validation_basis']}) | "
            f"MITRE={techniques} | evidence={alert['evidence_event_ids']}"
        )
        print(f"    Reason: {alert['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
