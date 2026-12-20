"""Load, validate, and summarize synthetic OT/ICS fixtures for Milestone 1."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any

EVENT_ID_RE = re.compile(r"^syn-evt-[0-9]{4}$")
UTC_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

FORBIDDEN_TELEMETRY_KEYS = {
    "fixture_metadata",
    "expected_alert",
    "expected_rule",
    "expected_disposition",
    "scenario",
    "label",
    "labels",
    "ground_truth",
}

REQUIRED_SCENARIOS = {
    "normal_hmi_polling",
    "approved_maintenance_write",
    "write_unexpected_source",
    "write_outside_maintenance_window",
    "approved_inventory_activity",
    "unexpected_discovery_activity",
}

ALLOWED_EVENT_KEYS = {
    "event_id",
    "telemetry_origin",
    "timestamp",
    "telemetry",
    "fixture_metadata",
}
ALLOWED_TELEMETRY_KEYS = {
    "event_type",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "conn_state",
    "related_event_ids",
    "correlation_ref",
    "modbus",
}
ALLOWED_MODBUS_KEYS = {
    "unit_id",
    "transaction_id",
    "function_code",
    "function_name",
    "direction",
    "register_address",
    "coil_address",
    "quantity",
    "value",
}
ALLOWED_METADATA_KEYS = {
    "scenario",
    "expected_alert",
    "expected_rule",
    "expected_disposition",
    "notes",
}


def strip_labels_for_detection(event: dict[str, Any]) -> dict[str, Any]:
    """Return only detection-visible fields, excluding fixture_metadata."""
    return {
        "event_id": event["event_id"],
        "telemetry_origin": event["telemetry_origin"],
        "timestamp": event["timestamp"],
        "telemetry": event["telemetry"],
    }


def _find_forbidden_keys(obj: Any, path: str = "telemetry") -> list[str]:
    """Recursively ensure no label-leakage keys appear inside telemetry."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            current = f"{path}.{key}"
            if key in FORBIDDEN_TELEMETRY_KEYS:
                hits.append(current)
            hits.extend(_find_forbidden_keys(value, current))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, f"{path}[{idx}]"))
    return hits


def _validate_ipv4(value: Any, field_name: str, errors: list[str]) -> None:
    if not isinstance(value, str):
        errors.append(f"{field_name} must be an IPv4 string")
        return
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        errors.append(f"{field_name} is not a valid IPv4 address: {value!r}")


def _validate_port(value: Any, field_name: str, errors: list[str]) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
        errors.append(f"{field_name} must be an integer in 1..65535, got {value!r}")


def _validate_modbus(modbus: Any, prefix: str, errors: list[str]) -> None:
    if not isinstance(modbus, dict):
        errors.append(f"{prefix}.telemetry.modbus must be an object")
        return
    extra = set(modbus.keys()) - ALLOWED_MODBUS_KEYS
    if extra:
        errors.append(f"{prefix}.telemetry.modbus has unexpected keys: {sorted(extra)}")
    for req in ("unit_id", "transaction_id", "function_code", "function_name", "direction"):
        if req not in modbus:
            errors.append(f"{prefix}.telemetry.modbus missing required field {req!r}")
    if "direction" in modbus and modbus["direction"] not in ("request", "response"):
        errors.append(f"{prefix}.telemetry.modbus.direction invalid: {modbus['direction']!r}")
    fc = modbus.get("function_code")
    if isinstance(fc, bool) or not isinstance(fc, int) or not (1 <= fc <= 127):
        errors.append(f"{prefix}.telemetry.modbus.function_code invalid: {fc!r}")


def validate_dataset(dataset: dict[str, Any]) -> list[str]:
    """Validate dataset schema, unique IDs, references, and label isolation."""
    errors: list[str] = []

    if not isinstance(dataset, dict):
        return ["Dataset root must be a JSON object"]

    if not isinstance(dataset.get("dataset_id"), str) or not dataset["dataset_id"].strip():
        errors.append("Missing or empty 'dataset_id'")
    if dataset.get("timezone") != "UTC":
        errors.append(f"Dataset timezone must be 'UTC', got {dataset.get('timezone')!r}")

    events = dataset.get("events")
    if not isinstance(events, list) or not events:
        errors.append("Dataset 'events' must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    all_ids: set[str] = set()
    for event in events:
        if isinstance(event, dict) and isinstance(event.get("event_id"), str):
            all_ids.add(event["event_id"])

    seen_scenarios: set[str] = set()

    for idx, event in enumerate(events):
        prefix = f"events[{idx}]"
        if not isinstance(event, dict):
            errors.append(f"{prefix} must be an object")
            continue

        extra_top = set(event.keys()) - ALLOWED_EVENT_KEYS
        if extra_top:
            errors.append(f"{prefix} has unexpected top-level keys: {sorted(extra_top)}")

        for req in ALLOWED_EVENT_KEYS:
            if req not in event:
                errors.append(f"{prefix} missing required key {req!r}")

        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not EVENT_ID_RE.match(event_id):
            errors.append(f"{prefix}.event_id must match ^syn-evt-[0-9]{{4}}$, got {event_id!r}")
        elif event_id in seen_ids:
            errors.append(f"Duplicate event_id detected: {event_id!r}")
        else:
            seen_ids.add(event_id)

        if event.get("telemetry_origin") != "synthetic":
            errors.append(
                f"{prefix}.telemetry_origin must be 'synthetic', got {event.get('telemetry_origin')!r}"
            )

        ts = event.get("timestamp")
        if not isinstance(ts, str) or not UTC_TS_RE.match(ts):
            errors.append(f"{prefix}.timestamp must be fixed UTC ISO-8601 (...Z), got {ts!r}")
        else:
            try:
                datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                errors.append(f"{prefix}.timestamp is not a valid calendar timestamp: {ts!r}")

        telemetry = event.get("telemetry")
        if not isinstance(telemetry, dict):
            errors.append(f"{prefix}.telemetry must be an object")
        else:
            extra_tel = set(telemetry.keys()) - ALLOWED_TELEMETRY_KEYS
            if extra_tel:
                errors.append(f"{prefix}.telemetry has unexpected keys: {sorted(extra_tel)}")

            forbidden_hits = _find_forbidden_keys(telemetry, f"{prefix}.telemetry")
            for hit in forbidden_hits:
                errors.append(f"Label leakage detected in detection telemetry at {hit}")

            for req in (
                "event_type",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
                "protocol",
                "conn_state",
                "related_event_ids",
                "correlation_ref",
            ):
                if req not in telemetry:
                    errors.append(f"{prefix}.telemetry missing required key {req!r}")

            _validate_ipv4(telemetry.get("src_ip"), f"{prefix}.telemetry.src_ip", errors)
            _validate_ipv4(telemetry.get("dst_ip"), f"{prefix}.telemetry.dst_ip", errors)
            _validate_port(telemetry.get("src_port"), f"{prefix}.telemetry.src_port", errors)
            _validate_port(telemetry.get("dst_port"), f"{prefix}.telemetry.dst_port", errors)

            event_type = telemetry.get("event_type")
            if event_type not in ("modbus", "network_conn"):
                errors.append(f"{prefix}.telemetry.event_type invalid: {event_type!r}")
            elif event_type == "modbus":
                if "modbus" not in telemetry or telemetry["modbus"] is None:
                    errors.append(f"{prefix}.telemetry.modbus required when event_type == 'modbus'")
                else:
                    _validate_modbus(telemetry["modbus"], prefix, errors)
            elif telemetry.get("modbus") is not None:
                errors.append(f"{prefix}.telemetry.modbus must be absent/null for network_conn")

            rel_ids = telemetry.get("related_event_ids")
            if not isinstance(rel_ids, list):
                errors.append(f"{prefix}.telemetry.related_event_ids must be a list")
            else:
                for rel_id in rel_ids:
                    if rel_id == event_id:
                        errors.append(f"{prefix}.telemetry.related_event_ids cannot reference self ({event_id})")
                    elif rel_id not in all_ids:
                        errors.append(f"{prefix}.telemetry.related_event_ids references unknown event_id {rel_id!r}")

            corr = telemetry.get("correlation_ref")
            if not isinstance(corr, str) or not corr.strip():
                errors.append(f"{prefix}.telemetry.correlation_ref must be a non-empty string")

        meta = event.get("fixture_metadata")
        if not isinstance(meta, dict):
            errors.append(f"{prefix}.fixture_metadata must be an object")
        else:
            extra_meta = set(meta.keys()) - ALLOWED_METADATA_KEYS
            if extra_meta:
                errors.append(f"{prefix}.fixture_metadata has unexpected keys: {sorted(extra_meta)}")
            for req in ALLOWED_METADATA_KEYS:
                if req not in meta:
                    errors.append(f"{prefix}.fixture_metadata missing required key {req!r}")
            scenario = meta.get("scenario")
            if scenario not in REQUIRED_SCENARIOS:
                errors.append(f"{prefix}.fixture_metadata.scenario invalid: {scenario!r}")
            else:
                seen_scenarios.add(scenario)
            if not isinstance(meta.get("expected_alert"), bool):
                errors.append(f"{prefix}.fixture_metadata.expected_alert must be boolean")
            if meta.get("expected_disposition") not in ("benign", "suspicious"):
                errors.append(
                    f"{prefix}.fixture_metadata.expected_disposition invalid: {meta.get('expected_disposition')!r}"
                )

    missing_scenarios = REQUIRED_SCENARIOS - seen_scenarios
    if missing_scenarios:
        errors.append(f"Dataset missing required Milestone 1 scenarios: {sorted(missing_scenarios)}")

    return errors


def load_fixtures(path: Path) -> dict[str, Any]:
    """Load JSON fixture file from disk."""
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def print_summary(dataset: dict[str, Any]) -> None:
    """Print a human-readable summary of validated fixtures."""
    events = dataset["events"]
    scenario_counts = Counter(e["fixture_metadata"]["scenario"] for e in events)
    origin_counts = Counter(e["telemetry_origin"] for e in events)
    expected_alerts = sum(1 for e in events if e["fixture_metadata"]["expected_alert"])

    print(f"Dataset ID       : {dataset['dataset_id']}")
    print(f"Timezone         : {dataset['timezone']}")
    print(f"Total Events     : {len(events)}")
    print(f"Unique Event IDs : {len({e['event_id'] for e in events})}")
    print(f"Telemetry Origins: {dict(origin_counts)}")
    print(f"Expected Alerts  : {expected_alerts} alert events / {len(events) - expected_alerts} non-alert events")
    print("Label Isolation  : PASS (no expected_* or scenario keys in telemetry)")
    print("\nScenario Breakdown:")
    for scenario in sorted(scenario_counts):
        print(f"  - {scenario}: {scenario_counts[scenario]} event(s)")

    print("\nEvent Summary:")
    header = (
        f"{'Event ID':<13} {'Timestamp (UTC)':<21} {'Origin':<10} "
        f"{'Source -> Dest':<33} {'Detail':<24} {'Ref':<29} {'Scenario'}"
    )
    print(header)
    print("-" * len(header))
    for event in events:
        tel = event["telemetry"]
        meta = event["fixture_metadata"]
        flow = f"{tel['src_ip']} -> {tel['dst_ip']}:{tel['dst_port']}"
        if tel["event_type"] == "modbus":
            mb = tel["modbus"]
            detail = f"FC{mb['function_code']:02d} ({mb['direction'][:3]}) tx={mb['transaction_id']}"
        else:
            detail = f"TCP ({tel['conn_state']})"
        print(
            f"{event['event_id']:<13} {event['timestamp']:<21} {event['telemetry_origin']:<10} "
            f"{flow:<33} {detail:<24} {tel['correlation_ref']:<29} {meta['scenario']}"
        )


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_fixture = repo_root / "fixtures" / "synthetic_modbus_events.json"

    parser = argparse.ArgumentParser(description="Validate and summarize OT/ICS synthetic fixtures.")
    parser.add_argument(
        "--fixture",
        type=Path,
        default=default_fixture,
        help="Path to the synthetic fixture JSON file.",
    )
    args = parser.parse_args(argv)

    dataset = load_fixtures(args.fixture)
    errors = validate_dataset(dataset)
    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("VALIDATION PASSED\n")
    print_summary(dataset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
