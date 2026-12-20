# Single-Node Elasticsearch & Kibana SIEM Setup (Milestone 4)

## Components

- `siem/docker-compose.yml` — Single-node Elasticsearch `8.15.3` (`127.0.0.1:9200`) + Kibana `8.15.3` (`127.0.0.1:5601`), security disabled for local offline demo.
- `siem/index_templates.json` — Explicit index mappings for `ot-alerts` and `ot-telemetry`.
- `siem/ingest_to_es.py` — Repeatable, idempotent ingest script (`_id == alert_id` / `_id == event_id`). Supports `--dry-run` when Docker/ES is absent.
- `siem/kibana/ot_soc_triage_dashboard.ndjson` — Importable Kibana dashboard (`ot-soc-triage-dashboard`) featuring:
  - Alert timeline (`OT Alert Timeline by Rule`)
  - Telemetry origin breakdown (`Alerts by Telemetry Origin`)
  - Alert triage table (`timestamp`, `alert_id`, `rule_name`, `source_ip`, `affected_plc_ip`, `evidence_event_ids`, `reason`, `telemetry_origin`)
  - Supporting telemetry table (`event_id`, `telemetry.src_ip`, `telemetry.dst_ip`, `telemetry.modbus.*`, `telemetry.correlation_ref`, `telemetry.related_event_ids`)

## Reproduction Steps (When Docker Is Available)

```powershell
# 1. Start single-node Elasticsearch + Kibana
docker compose -f .\siem\docker-compose.yml up -d

# 2. Generate alerts and ingest telemetry + alerts + Kibana dashboard
python .\detections\run_detections.py
python .\siem\ingest_to_es.py --import-dashboard
```

## Verifying the Evidence Link in Kibana

1. Open Kibana (`http://localhost:5601`) -> **Analytics -> Dashboard -> OT/ICS SOC Triage — Modbus/TCP Monitoring**.
2. In **OT SOC Alert Triage Table**, locate alert `alrt-write-2328db3e4988` (`source_ip: 10.20.40.99`, `affected_plc_ip: 10.20.40.10`, `evidence_event_ids: ["syn-evt-0005", "syn-evt-0006"]`).
3. Apply the KQL filter `correlation_ref: "ref-unauth-src-write-001"` or `telemetry.correlation_ref: "ref-unauth-src-write-001"` (or `event_id: ("syn-evt-0005" or "syn-evt-0006")`) to isolate both the unauthorized `FC 05` request (`syn-evt-0005`) and the PLC's echoed response (`syn-evt-0006`) in the **Supporting OT Telemetry Evidence** panel.
4. Capture screenshots only from the running Kibana UI and save them under `docs/screenshots/`.
