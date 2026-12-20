"""Normalize native Zeek (conn.log, modbus.log) and Suricata (eve.json) logs.

Native sensor files in sensors/native/ are read-only inputs and remain strictly
distinct from normalized outputs in sensors/normalized/ and synthetic fixtures
in fixtures/. Synthetic events are never substituted for missing sensor logs.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

MODBUS_FC_NAMES = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    43: "Read Device Identification",
}


def _epoch_to_utc_iso(ts_val: Any) -> str:
    """Convert Zeek epoch float/string or ISO timestamp to YYYY-MM-DDTHH:MM:SSZ."""
    if isinstance(ts_val, (int, float)):
        dt = datetime.fromtimestamp(float(ts_val), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    text = str(ts_val).strip()
    try:
        dt = datetime.fromtimestamp(float(text), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    if text.endswith("+0000") or text.endswith("+00:00"):
        text = text.replace("+0000", "Z").replace("+00:00", "Z")
    if "." in text and text.endswith("Z"):
        text = text.split(".", 1)[0] + "Z"
    return text


def _parse_zeek_log(path: Path) -> list[dict[str, Any]]:
    """Parse Zeek log in either JSON-lines or standard Zeek ASCII TSV format."""
    rows: list[dict[str, Any]] = []
    fields: list[str] = []
    separator = "\t"
    unset_field = "-"

    with path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("{"):
                rows.append(json.loads(line))
                continue
            if line.startswith("#separator"):
                sep_spec = line.split(" ", 1)[1]
                separator = bytes(sep_spec, "utf-8").decode("unicode_escape")
                continue
            if line.startswith("#unset_field"):
                unset_field = line.split(separator, 1)[1] if separator in line else "-"
                continue
            if line.startswith("#fields"):
                fields = line.split(separator)[1:]
                continue
            if line.startswith("#"):
                continue
            if fields:
                values = line.split(separator)
                row: dict[str, Any] = {}
                for key, val in zip(fields, values):
                    row[key] = None if val == unset_field else val
                rows.append(row)
    return rows


def normalize_zeek_logs(conn_log: Path | None, modbus_log: Path | None) -> list[dict[str, Any]]:
    """Convert Zeek conn.log and modbus.log rows into normalized events."""
    events: list[dict[str, Any]] = []
    conn_by_uid: dict[str, dict[str, Any]] = {}

    if conn_log and conn_log.exists():
        for idx, row in enumerate(_parse_zeek_log(conn_log), start=1):
            uid = str(row.get("uid") or f"zeek-conn-{idx:04d}")
            conn_by_uid[uid] = row
            events.append(
                {
                    "event_id": f"zeek-conn-{idx:04d}",
                    "telemetry_origin": "zeek",
                    "timestamp": _epoch_to_utc_iso(row["ts"]),
                    "telemetry": {
                        "event_type": "network_conn",
                        "src_ip": str(row["id.orig_h"]),
                        "src_port": int(row["id.orig_p"]),
                        "dst_ip": str(row["id.resp_h"]),
                        "dst_port": int(row["id.resp_p"]),
                        "protocol": str(row.get("proto") or "tcp"),
                        "conn_state": str(row.get("conn_state") or "SF"),
                        "related_event_ids": [],
                        "correlation_ref": uid,
                    },
                }
            )

    if modbus_log and modbus_log.exists():
        for idx, row in enumerate(_parse_zeek_log(modbus_log), start=1):
            uid = str(row.get("uid") or f"zeek-mb-{idx:04d}")
            conn = conn_by_uid.get(uid, {})
            func_str = str(row.get("func") or "")
            func_norm = func_str.replace("_", " ").strip().lower()
            fc_num = int(row["func_code"]) if row.get("func_code") is not None else 0
            if fc_num == 0 and func_norm:
                for code, name in MODBUS_FC_NAMES.items():
                    if name.lower() == func_norm or func_norm in name.lower():
                        fc_num = code
                        break
            pdu_type = str(row.get("pdu_type") or "REQ").upper()
            direction = "response" if pdu_type.startswith("RESP") else "request"
            orig_ip = str(row.get("id.orig_h") or conn.get("id.orig_h"))
            orig_port = int(row.get("id.orig_p") or conn.get("id.orig_p") or 0)
            resp_ip = str(row.get("id.resp_h") or conn.get("id.resp_h"))
            resp_port = int(row.get("id.resp_p") or conn.get("id.resp_p") or 502)
            src_ip, src_port, dst_ip, dst_port = (
                (resp_ip, resp_port, orig_ip, orig_port)
                if direction == "response"
                else (orig_ip, orig_port, resp_ip, resp_port)
            )
            events.append(
                {
                    "event_id": f"zeek-mb-{idx:04d}",
                    "telemetry_origin": "zeek",
                    "timestamp": _epoch_to_utc_iso(row["ts"]),
                    "telemetry": {
                        "event_id_native_uid": uid,
                        "event_type": "modbus",
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": "modbus_tcp",
                        "conn_state": str(conn.get("conn_state") or "SF"),
                        "related_event_ids": [],
                        "correlation_ref": uid,
                        "modbus": {
                            "unit_id": int(row.get("unit_id") or row.get("unit") or 1),
                            "transaction_id": int(row.get("tid") or 0),
                            "function_code": fc_num,
                            "function_name": MODBUS_FC_NAMES.get(fc_num, func_str or "Unknown"),
                            "direction": direction,
                        },
                    },
                }
            )
    return events


def normalize_suricata_eve(eve_json: Path | None) -> list[dict[str, Any]]:
    """Convert Suricata EVE JSON alert/modbus records into normalized events."""
    events: list[dict[str, Any]] = []
    if not eve_json or not eve_json.exists():
        return events

    with eve_json.open("r", encoding="utf-8") as handle:
        idx = 0
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            record = json.loads(line)
            ev_type = record.get("event_type")
            if ev_type not in ("alert", "modbus"):
                continue
            idx += 1
            flow_id = str(record.get("flow_id") or f"suri-{idx:04d}")
            mb = record.get("modbus") or {}
            mb_req = mb.get("request") if isinstance(mb.get("request"), dict) else {}
            fc = mb.get("function_code")
            if fc is None:
                fc = mb_req.get("function_raw")
            tx_id = mb_req.get("transaction_id") if mb_req.get("transaction_id") is not None else mb.get("id")
            unit_id = mb_req.get("unit_id") if mb_req.get("unit_id") is not None else mb.get("unit_id")
            telemetry: dict[str, Any] = {
                "event_type": "modbus" if mb else "network_conn",
                "src_ip": str(record.get("src_ip")),
                "src_port": int(record.get("src_port") or 0),
                "dst_ip": str(record.get("dest_ip")),
                "dst_port": int(record.get("dest_port") or 0),
                "protocol": "modbus_tcp" if mb else str(record.get("proto") or "tcp").lower(),
                "conn_state": "SF",
                "related_event_ids": [],
                "correlation_ref": flow_id,
            }
            if ev_type == "alert" and "alert" in record:
                telemetry["suricata_visibility"] = {
                    "signature_id": record["alert"].get("signature_id"),
                    "signature": record["alert"].get("signature"),
                }
            if mb:
                fc_int = int(fc) if fc is not None else 0
                telemetry["modbus"] = {
                    "unit_id": int(unit_id if unit_id is not None else 1),
                    "transaction_id": int(tx_id or 0),
                    "function_code": fc_int,
                    "function_name": MODBUS_FC_NAMES.get(fc_int, f"FC-{fc_int}"),
                    "direction": "request",
                }
            events.append(
                {
                    "event_id": f"suri-evt-{idx:04d}",
                    "telemetry_origin": "suricata",
                    "timestamp": _epoch_to_utc_iso(record["timestamp"]),
                    "telemetry": telemetry,
                }
            )
    return events


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent

    parser = argparse.ArgumentParser(
        description="Normalize native Zeek and Suricata sensor outputs into sensors/normalized/."
    )
    parser.add_argument(
        "--native-dir",
        type=Path,
        default=repo_root / "sensors" / "native",
        help="Directory containing zeek/ and suricata/ native sensor subdirectories.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "sensors" / "normalized" / "sensor_events.json",
        help="Normalized JSON output path.",
    )
    parser.add_argument(
        "--require-native",
        action="store_true",
        help="Exit non-zero if no native Zeek or Suricata logs are present.",
    )
    args = parser.parse_args(argv)

    native_zeek = args.native_dir / "zeek"
    native_suri = args.native_dir / "suricata"
    out_file = args.output

    conn_log = native_zeek / "conn.log"
    modbus_log = native_zeek / "modbus.log"
    eve_json = native_suri / "eve.json"

    present = [p for p in (conn_log, modbus_log, eve_json) if p.exists()]
    if not present:
        print("NO NATIVE SENSOR OUTPUTS FOUND")
        print("Checked:")
        print(f"  - {conn_log}")
        print(f"  - {modbus_log}")
        print(f"  - {eve_json}")
        print(
            "Status: Supply a benign Modbus/TCP PCAP and run sensors/run_offline_sensors.ps1 "
            "on a host with Docker/Zeek/Suricata. Synthetic fixtures were NOT substituted."
        )
        return 2 if args.require_native else 0

    normalized = normalize_zeek_logs(conn_log, modbus_log) + normalize_suricata_eve(eve_json)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "dataset_id": "ot-biw-normalized-sensor-events",
        "timezone": "UTC",
        "sources_processed": [str(p.relative_to(repo_root)) for p in present],
        "events": normalized,
    }
    with out_file.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    print(f"Normalized {len(normalized)} native sensor event(s) -> {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
