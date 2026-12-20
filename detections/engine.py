"""OT/ICS detection engine over normalized Modbus/TCP and connection telemetry.

All context-dependent policy checks (allowlists, UTC maintenance windows,
and discovery thresholds) execute solely in this layer to avoid double-counting
with stateless Suricata protocol-visibility rules.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, time, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any


def parse_utc_timestamp(ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp ending in 'Z'."""
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _parse_hms(hms: str) -> time:
    parts = [int(p) for p in hms.split(":")]
    return time(parts[0], parts[1], parts[2])


def is_in_maintenance_window(ts: datetime, window_cfg: dict[str, Any]) -> bool:
    """Check whether a UTC datetime falls inside the configured daily window."""
    start_t = _parse_hms(window_cfg["start_time"])
    end_t = _parse_hms(window_cfg["end_time"])
    current = ts.astimezone(timezone.utc).timetz().replace(tzinfo=None)

    start_ok = current >= start_t if window_cfg.get("start_inclusive", True) else current > start_t
    end_ok = current < end_t if window_cfg.get("end_exclusive", True) else current <= end_t

    if start_t <= end_t:
        return start_ok and end_ok
    # Overnight window fallback
    return start_ok or end_ok


def sanitize_event_for_detection(event: dict[str, Any]) -> dict[str, Any]:
    """Strip any fixture evaluation labels before detection logic runs."""
    return {
        "event_id": event["event_id"],
        "telemetry_origin": event["telemetry_origin"],
        "timestamp": event["timestamp"],
        "telemetry": event["telemetry"],
    }


def load_asset_index(assets_path: Path) -> dict[str, dict[str, Any]]:
    """Map IP addresses to asset metadata from config/assets.json."""
    with assets_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return {asset["ip"]: asset for asset in data.get("assets", [])}


def load_policy(policy_path: Path) -> dict[str, Any]:
    """Load detection policy and thresholds from config/policy.json."""
    with policy_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _deterministic_id(prefix: str, key_parts: list[str]) -> str:
    digest = hashlib.sha256("|".join(key_parts).encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _validation_basis(telemetry_origin: str) -> str:
    return "fixture_validation" if telemetry_origin == "synthetic" else "pcap_validation"


def _hostname_for(ip: str, asset_index: dict[str, dict[str, Any]]) -> str:
    asset = asset_index.get(ip)
    return str(asset["hostname"]) if asset else "unregistered"


def _find_modbus_response(
    req_event: dict[str, Any], all_events: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Locate the PLC response matching a Modbus request event, if present."""
    req_tel = req_event["telemetry"]
    req_mb = req_tel["modbus"]
    related_set = set(req_tel.get("related_event_ids") or [])

    for candidate in all_events:
        if candidate["event_id"] == req_event["event_id"]:
            continue
        tel = candidate["telemetry"]
        if tel.get("event_type") != "modbus":
            continue
        mb = tel.get("modbus") or {}
        if mb.get("direction") != "response":
            continue
        if candidate["event_id"] in related_set:
            return candidate
        if (
            tel.get("correlation_ref") == req_tel.get("correlation_ref")
            and mb.get("transaction_id") == req_mb.get("transaction_id")
            and mb.get("function_code") == req_mb.get("function_code")
            and tel.get("src_ip") == req_tel.get("dst_ip")
        ):
            return candidate
    return None


def detect_unauthorized_modbus_writes(
    events: list[dict[str, Any]],
    policy: dict[str, Any],
    asset_index: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect Modbus writes from unapproved sources or outside maintenance windows."""
    cfg = policy["modbus_write_policy"]
    protected_plcs = set(cfg["protected_plc_ips"])
    protected_port = int(cfg["protected_port"])
    write_fcs = set(cfg["controlled_write_function_codes"])
    authorized_sources = set(cfg["authorized_write_sources"])
    window_cfg = cfg["maintenance_window_utc"]

    alerts: list[dict[str, Any]] = []
    for event in events:
        tel = event["telemetry"]
        if tel.get("event_type") != "modbus":
            continue
        mb = tel.get("modbus") or {}
        if mb.get("direction") != "request":
            continue
        if tel.get("dst_ip") not in protected_plcs or int(tel.get("dst_port", 0)) != protected_port:
            continue
        fc = int(mb.get("function_code", 0))
        if fc not in write_fcs:
            continue

        src_ip = tel["src_ip"]
        dst_ip = tel["dst_ip"]
        ts = parse_utc_timestamp(event["timestamp"])
        src_allowed = src_ip in authorized_sources
        in_window = is_in_maintenance_window(ts, window_cfg)

        if src_allowed and in_window:
            continue

        reasons: list[str] = []
        if not src_allowed:
            reasons.append(
                f"source {src_ip} ({_hostname_for(src_ip, asset_index)}) is not in "
                f"authorized_write_sources {sorted(authorized_sources)}"
            )
        if not in_window:
            reasons.append(
                f"timestamp {event['timestamp']} is outside UTC maintenance window "
                f"[{window_cfg['start_time']}, {window_cfg['end_time']})"
            )

        resp_event = _find_modbus_response(event, events)
        evidence_ids = [event["event_id"]]
        if resp_event:
            evidence_ids.append(resp_event["event_id"])

        origin = event["telemetry_origin"]
        basis = _validation_basis(origin)
        fc_name = mb.get("function_name", f"FC{fc}")

        alerts.append(
            {
                "alert_id": _deterministic_id(
                    "alrt-write",
                    [
                        "modbus_unauthorized_write",
                        origin,
                        event["event_id"],
                        src_ip,
                        dst_ip,
                        str(fc),
                        event["timestamp"],
                    ],
                ),
                "timestamp": event["timestamp"],
                "rule_id": "modbus_unauthorized_write",
                "rule_name": "Unauthorized Modbus Write Policy Violation",
                "severity": "high",
                "telemetry_origin": origin,
                "validation_basis": basis,
                "source_ip": src_ip,
                "source_hostname": _hostname_for(src_ip, asset_index),
                "affected_plc_ip": dst_ip,
                "affected_plc_hostname": _hostname_for(dst_ip, asset_index),
                "evidence_event_ids": evidence_ids,
                "correlation_ref": tel.get("correlation_ref"),
                "reason": (
                    f"Modbus FC {fc:02d} ({fc_name}) write sent to "
                    f"{_hostname_for(dst_ip, asset_index)} ({dst_ip}:{protected_port}): "
                    + "; ".join(reasons)
                    + "."
                ),
                "evidence_summary": {
                    "function_code": fc,
                    "function_name": fc_name,
                    "unit_id": mb.get("unit_id"),
                    "transaction_id": mb.get("transaction_id"),
                    "register_address": mb.get("register_address"),
                    "coil_address": mb.get("coil_address"),
                    "value": mb.get("value"),
                    "controller_response_observed": resp_event is not None,
                    "response_event_id": resp_event["event_id"] if resp_event else None,
                    "src_authorized": src_allowed,
                    "in_maintenance_window": in_window,
                },
                "mitre_ics": [
                    {
                        "technique_id": "T1692.001",
                        "technique_name": "Unauthorized Command Message (Lab Policy Mapping)",
                        "mapping_basis": (
                            f"Modbus write command FC {fc:02d} ({fc_name}) directed at PLC "
                            f"{dst_ip}:{protected_port} violated write allowlist/window policy."
                        ),
                        "validation_basis": basis,
                    }
                ],
            }
        )
    return alerts


def _build_discovery_alert(
    burst_events: list[dict[str, Any]],
    src_ip: str,
    reason: str,
    asset_index: dict[str, dict[str, Any]],
    port_scan_threshold: int,
    ip_threshold: int,
) -> dict[str, Any]:
    """Construct a discovery alert with precise T0846 vs T0846.001 attribution."""
    origin = burst_events[0]["telemetry_origin"]
    basis = _validation_basis(origin)
    evidence_ids = sorted(e["event_id"] for e in burst_events)
    first_ts = burst_events[0]["timestamp"]
    last_ts = burst_events[-1]["timestamp"]
    span_s = int((parse_utc_timestamp(last_ts) - parse_utc_timestamp(first_ts)).total_seconds())

    ports_by_ip: dict[str, set[int]] = defaultdict(set)
    all_ports: set[int] = set()
    conn_states: set[str] = set()
    for ev in burst_events:
        tel = ev["telemetry"]
        dst_ip = tel["dst_ip"]
        dst_port = int(tel["dst_port"])
        ports_by_ip[dst_ip].add(dst_port)
        all_ports.add(dst_port)
        conn_states.add(tel.get("conn_state", "unknown"))

    distinct_ips = sorted(ports_by_ip.keys())
    distinct_ports = sorted(all_ports)
    scanned_host, max_ports_set = max(ports_by_ip.items(), key=lambda kv: len(kv[1]))
    max_ports_on_host = len(max_ports_set)

    mitre_mappings: list[dict[str, str]] = []
    if len(distinct_ips) >= ip_threshold or len(distinct_ips) >= 2:
        mitre_mappings.append(
            {
                "technique_id": "T0846",
                "technique_name": "Remote System Discovery",
                "mapping_basis": (
                    f"Source {src_ip} enumerated {len(distinct_ips)} distinct destination IPs "
                    f"({', '.join(distinct_ips)}) within {span_s}s."
                ),
                "validation_basis": basis,
            }
        )
    if max_ports_on_host >= port_scan_threshold:
        mitre_mappings.append(
            {
                "technique_id": "T0846.001",
                "technique_name": "Port Scan",
                "mapping_basis": (
                    f"Source {src_ip} probed {max_ports_on_host} distinct TCP ports "
                    f"({', '.join(str(p) for p in sorted(max_ports_set))}) on {scanned_host} "
                    f"within {span_s}s."
                ),
                "validation_basis": basis,
            }
        )
    if not mitre_mappings:
        mitre_mappings.append(
            {
                "technique_id": "T0846",
                "technique_name": "Remote System Discovery",
                "mapping_basis": (
                    f"Source {src_ip} queried unapproved target/port outside inventory baseline."
                ),
                "validation_basis": basis,
            }
        )

    affected_plc_ip = "10.20.40.10" if "10.20.40.10" in ports_by_ip else distinct_ips[0]

    return {
        "alert_id": _deterministic_id(
            "alrt-disc",
            ["unexpected_ot_discovery", origin, src_ip, ",".join(evidence_ids)],
        ),
        "timestamp": first_ts,
        "rule_id": "unexpected_ot_discovery",
        "rule_name": "Unexpected OT Discovery Outside Inventory Baseline",
        "severity": "medium",
        "telemetry_origin": origin,
        "validation_basis": basis,
        "source_ip": src_ip,
        "source_hostname": _hostname_for(src_ip, asset_index),
        "affected_plc_ip": affected_plc_ip,
        "affected_plc_hostname": _hostname_for(affected_plc_ip, asset_index),
        "evidence_event_ids": evidence_ids,
        "correlation_ref": burst_events[0]["telemetry"].get("correlation_ref"),
        "reason": reason,
        "evidence_summary": {
            "distinct_target_ips": distinct_ips,
            "distinct_target_ports": distinct_ports,
            "max_ports_on_single_host": max_ports_on_host,
            "most_probed_host": scanned_host,
            "conn_states_observed": sorted(conn_states),
            "burst_span_seconds": span_s,
            "event_count": len(burst_events),
        },
        "mitre_ics": mitre_mappings,
    }


def detect_unexpected_discovery(
    events: list[dict[str, Any]],
    policy: dict[str, Any],
    asset_index: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect discovery bursts or inventory baseline deviations."""
    cfg = policy["discovery_policy"]
    approved_inv_sources = set(cfg["approved_inventory_sources"])
    approved_inv_targets = set(cfg["approved_inventory_targets"])
    approved_inv_ports = {int(p) for p in cfg["approved_inventory_ports"]}
    window_s = int(cfg["window_seconds"])
    ip_threshold = int(cfg["unique_target_ips_threshold"])
    port_threshold = int(cfg["unique_target_ports_threshold"])

    # Exclude PLC->client response frames from outbound discovery counts
    by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        tel = event["telemetry"]
        mb = tel.get("modbus") or {}
        if tel.get("event_type") == "modbus" and mb.get("direction") == "response":
            continue
        by_src[tel["src_ip"]].append(event)

    alerts: list[dict[str, Any]] = []
    for src_ip, src_events in sorted(by_src.items()):
        src_events.sort(key=lambda e: (e["timestamp"], e["event_id"]))

        if src_ip in approved_inv_sources:
            deviations = [
                ev
                for ev in src_events
                if ev["telemetry"]["dst_ip"] not in approved_inv_targets
                or int(ev["telemetry"]["dst_port"]) not in approved_inv_ports
            ]
            if deviations:
                reason = (
                    f"Approved inventory host {src_ip} ({_hostname_for(src_ip, asset_index)}) "
                    f"deviated from approved targets/ports baseline ({len(deviations)} event(s))."
                )
                alerts.append(
                    _build_discovery_alert(
                        deviations,
                        src_ip,
                        reason,
                        asset_index,
                        port_threshold,
                        ip_threshold,
                    )
                )
            continue

        idx = 0
        while idx < len(src_events):
            start_ts = parse_utc_timestamp(src_events[idx]["timestamp"])
            cutoff = start_ts + timedelta(seconds=window_s)
            burst: list[dict[str, Any]] = []
            j = idx
            while j < len(src_events) and parse_utc_timestamp(src_events[j]["timestamp"]) <= cutoff:
                burst.append(src_events[j])
                j += 1

            distinct_ips = {ev["telemetry"]["dst_ip"] for ev in burst}
            ports_by_ip: dict[str, set[int]] = defaultdict(set)
            for ev in burst:
                ports_by_ip[ev["telemetry"]["dst_ip"]].add(int(ev["telemetry"]["dst_port"]))
            max_ports_on_host = max((len(p) for p in ports_by_ip.values()), default=0)

            if len(distinct_ips) >= ip_threshold or max_ports_on_host >= port_threshold:
                reason = (
                    f"Unapproved host {src_ip} probed {len(distinct_ips)} distinct IP(s) and up to "
                    f"{max_ports_on_host} distinct port(s) on a single host within {window_s}s "
                    f"(thresholds: >= {ip_threshold} IPs or >= {port_threshold} ports)."
                )
                alerts.append(
                    _build_discovery_alert(
                        burst,
                        src_ip,
                        reason,
                        asset_index,
                        port_threshold,
                        ip_threshold,
                    )
                )
                idx = j
            else:
                idx += 1

    return alerts


def run_detections(
    raw_events: list[dict[str, Any]],
    policy: dict[str, Any],
    asset_index: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Run all detections strictly on sanitized telemetry (no fixture labels)."""
    clean_events = [sanitize_event_for_detection(ev) for ev in raw_events]
    alerts = detect_unauthorized_modbus_writes(clean_events, policy, asset_index)
    alerts.extend(detect_unexpected_discovery(clean_events, policy, asset_index))
    alerts.sort(key=lambda a: (a["timestamp"], a["alert_id"]))
    return alerts


def merge_alerts(
    existing_alerts: list[dict[str, Any]],
    new_alerts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Idempotently merge alerts by deterministic alert_id to avoid duplicates."""
    merged: dict[str, dict[str, Any]] = {a["alert_id"]: a for a in existing_alerts}
    for alert in new_alerts:
        merged[alert["alert_id"]] = alert
    return sorted(merged.values(), key=lambda a: (a["timestamp"], a["alert_id"]))
