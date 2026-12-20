"""Repeatable, idempotent ingest pipeline for Elasticsearch & Kibana.

Uses deterministic document IDs (_id == event_id / alert_id) so repeated
ingestions update in place without creating duplicate records. Supports
--dry-run to validate bulk NDJSON payloads offline when Elasticsearch is not
running.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any
from urllib import error, request

SIEM_DIR = Path(__file__).resolve().parent
REPO_ROOT = SIEM_DIR.parent
DETECTIONS_DIR = REPO_ROOT / "detections"
if str(DETECTIONS_DIR) not in sys.path:
    sys.path.insert(0, str(DETECTIONS_DIR))

from engine import sanitize_event_for_detection  # noqa: E402


def build_bulk_ndjson(
    telemetry_events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """Build Elasticsearch Bulk API NDJSON payload with deterministic IDs."""
    lines: list[str] = []
    sanitized_events: list[dict[str, Any]] = []

    for ev in telemetry_events:
        clean = sanitize_event_for_detection(ev)
        sanitized_events.append(clean)
        lines.append(json.dumps({"index": {"_index": "ot-telemetry", "_id": clean["event_id"]}}))
        lines.append(json.dumps(clean))

    for alert in alerts:
        lines.append(json.dumps({"index": {"_index": "ot-alerts", "_id": alert["alert_id"]}}))
        lines.append(json.dumps(alert))

    return "\n".join(lines) + "\n", sanitized_events, alerts


def _http_request(url: str, method: str, body: bytes | None = None, content_type: str = "application/json") -> tuple[int, str]:
    req = request.Request(url, data=body, method=method)
    req.add_header("Content-Type", content_type)
    if "/api/saved_objects/" in url:
        req.add_header("kbn-xsrf", "true")
    with request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def ensure_indices(es_url: str, templates_path: Path) -> None:
    """Create indices with explicit OT mappings if they do not exist."""
    templates = json.loads(templates_path.read_text(encoding="utf-8"))
    for index_name, mapping in templates.items():
        url = f"{es_url.rstrip('/')}/{index_name}"
        try:
            _http_request(url, "PUT", json.dumps(mapping).encode("utf-8"))
        except error.HTTPError as exc:
            if exc.code != 400 or "resource_already_exists_exception" not in exc.read().decode("utf-8", errors="ignore"):
                raise


def push_bulk(es_url: str, ndjson_payload: str) -> dict[str, Any]:
    """Send Bulk NDJSON to Elasticsearch and verify zero item errors."""
    url = f"{es_url.rstrip('/')}/_bulk?refresh=true"
    _, resp_text = _http_request(url, "POST", ndjson_payload.encode("utf-8"), content_type="application/x-ndjson")
    result = json.loads(resp_text)
    if result.get("errors"):
        raise RuntimeError(f"Elasticsearch bulk ingest reported item errors: {result}")
    return result


def import_kibana_dashboard(kibana_url: str, ndjson_path: Path) -> dict[str, Any]:
    """Import saved objects NDJSON into Kibana via multipart/form-data."""
    boundary = "----OtLabSavedObjectsBoundary"
    file_bytes = ndjson_path.read_bytes()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{ndjson_path.name}"\r\n'
        "Content-Type: application/ndjson\r\n\r\n"
    ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    url = f"{kibana_url.rstrip('/')}/api/saved_objects/_import?overwrite=true"
    _, resp_text = _http_request(
        url,
        "POST",
        body,
        content_type=f"multipart/form-data; boundary={boundary}",
    )
    return json.loads(resp_text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest OT telemetry & alerts into Elasticsearch.")
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=REPO_ROOT / "fixtures" / "synthetic_modbus_events.json",
    )
    parser.add_argument(
        "--sensor-events",
        type=Path,
        default=REPO_ROOT / "sensors" / "normalized" / "sensor_events.json",
    )
    parser.add_argument(
        "--alerts",
        type=Path,
        default=REPO_ROOT / "detections" / "output" / "alerts.json",
    )
    parser.add_argument("--es-url", default="http://localhost:9200")
    parser.add_argument("--kibana-url", default="http://localhost:5601")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Write bulk NDJSON to siem/output/bulk_ingest.ndjson without connecting to ES.",
    )
    parser.add_argument(
        "--dry-run-out",
        type=Path,
        default=SIEM_DIR / "output" / "bulk_ingest.ndjson",
    )
    parser.add_argument(
        "--import-dashboard",
        action="store_true",
        help="Also import siem/kibana/ot_soc_triage_dashboard.ndjson into Kibana.",
    )
    args = parser.parse_args(argv)

    events = list(json.loads(args.fixtures.read_text(encoding="utf-8")).get("events", []))
    if args.sensor_events.exists():
        events.extend(json.loads(args.sensor_events.read_text(encoding="utf-8")).get("events", []))

    if not args.alerts.exists():
        print(f"Alerts file not found: {args.alerts}. Run detections/run_detections.py first.", file=sys.stderr)
        return 1
    alerts = list(json.loads(args.alerts.read_text(encoding="utf-8")).get("alerts", []))

    ndjson_payload, clean_events, alerts = build_bulk_ndjson(events, alerts)

    if args.dry_run:
        args.dry_run_out.parent.mkdir(parents=True, exist_ok=True)
        args.dry_run_out.write_text(ndjson_payload, encoding="utf-8")
        print(
            f"DRY-RUN INGEST READY: {len(clean_events)} ot-telemetry docs + "
            f"{len(alerts)} ot-alerts docs -> {args.dry_run_out}"
        )
        return 0

    try:
        ensure_indices(args.es_url, SIEM_DIR / "index_templates.json")
        bulk_resp = push_bulk(args.es_url, ndjson_payload)
        print(
            f"ELASTICSEARCH INGEST OK: {len(bulk_resp.get('items', []))} item(s) indexed "
            f"into ot-telemetry and ot-alerts at {args.es_url}"
        )
        if args.import_dashboard:
            dash_path = SIEM_DIR / "kibana" / "ot_soc_triage_dashboard.ndjson"
            kbn_resp = import_kibana_dashboard(args.kibana_url, dash_path)
            print(f"KIBANA IMPORT OK: {kbn_resp}")
    except (error.URLError, error.HTTPError, TimeoutError, OSError) as exc:
        print(f"LIVE SIEM INGEST BLOCKED: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
