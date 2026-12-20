# OT/ICS Threat Detection Lab — Modbus/TCP Monitoring and SOC Triage

## Project Overview

A self-contained, reproducible defensive OT/ICS monitoring portfolio lab built around a fictional automotive Body-in-White (BiW) conveyor cell (`CELL-BIW-02`). It demonstrates how an OT SOC analyst traces a Modbus/TCP alert from Kibana down to the supporting network/protocol evidence, evaluates controller acknowledgment vs. physical process uncertainty, maps evidence to MITRE ATT&CK for ICS, and escalates safely to Plant Operations.

> **Disclaimer:** All plant names, cell identifiers, hostnames, and IP addresses (`10.20.40.0/24`) are fictional. No employer data or active attack tooling is included. The offline demo runs from a clean checkout with Python 3 standard library only—no Docker, OpenPLC, or live SIEM required.

---

## Cell Topology & Baseline Policy

```mermaid
flowchart LR
    subgraph L2["Purdue Level 2 — Cell Operations (10.20.40.0/24)"]
        HMI["hmi-biw-01 (10.20.40.20)<br/>Read-Only Polling (FC 01, 03, 04)"]
        EWS["ews-biw-01 (10.20.40.30)<br/>Approved Writes (02:00-04:00 UTC)"]
        INV["inv-ot-01 (10.20.40.40)<br/>Scheduled Asset Census"]
        ROGUE["Unregistered Host<br/>10.20.40.99 / 10.20.40.155"]
    end

    SW["Industrial Managed Switch<br/>Passive SPAN / TAP"]
    PLC["plc-biw-conv-01 (10.20.40.10:502)<br/>Unit ID 1 — Conveyor PLC"]

    HMI -->|"TCP/502 Reads"| SW
    EWS -->|"TCP/502 Maint Writes"| SW
    INV -->|"Approved Baseline"| SW
    ROGUE -.->|"Policy Violation / Discovery"| SW
    SW --> PLC
```

Full asset inventory, UTC timezone standard, and maintenance policy: [docs/topology.md](docs/topology.md).

---

## Quick Start (Offline Clean Checkout)

Run from the repository root in Windows PowerShell (zero third-party Python dependencies):

```powershell
# 1. Validate synthetic fixture schema, unique IDs, and label isolation
python .\validation\load_and_validate.py

# 2. Normalize native sensor logs if present (never substitutes synthetic fixtures)
python .\sensors\normalize_sensors.py

# 3. Run detections twice to confirm idempotent deduplication
python .\detections\run_detections.py --reset-output
python .\detections\run_detections.py

# 4. Generate and verify the Elasticsearch bulk ingest payload offline
python .\siem\ingest_to_es.py --dry-run

# 5. Run the complete validation test suite (Milestones 1–5)
python -m unittest discover -s .\validation -v
```

### Live Container Workflows (Docker Desktop Verified)

- **Single-node Elasticsearch & Kibana (`8.15.3`):**
  ```powershell
  docker compose -f .\siem\docker-compose.yml up -d
  python .\siem\ingest_to_es.py --import-dashboard
  ```
- **Offline Zeek (`7.0.5`) & Suricata (`7.0.8`) PCAP Analysis:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\sensors\run_offline_sensors.ps1 -PcapPath .\sensors\native\benign_openplc.pcap
  python .\sensors\normalize_sensors.py --require-native
  python .\detections\run_detections.py --input .\sensors\normalized\sensor_events.json --output .\detections\output\openplc_baseline_alerts.json --reset-output
  ```
- **Isolated OpenPLC Conveyor Baseline (`ot-lab-openplc:v3`):**
  ```powershell
  docker compose -f .\openplc\docker-compose.yml up -d --build
  python .\openplc\benign_modbus_client.py --host 127.0.0.1 --port 1502 --poll-cycles 3 --approved-setpoint 1300
  ```

---

## Detection Logic in Plain English

Modbus/TCP has no built-in login or authorization—any device that can reach port `502` on a PLC can send a command that stops a motor or changes a speed setpoint. Instead of alerting on *all* Modbus traffic (which would flood analysts with normal HMI polling), this lab puts **stateless protocol visibility** in Suricata (`ot-modbus-visibility.rules`) and **context-aware policy rules** in one detection layer (`detections/engine.py`) so each incident produces a single, explainable alert:

1. **Unauthorized Modbus Write (`modbus_unauthorized_write` -> MITRE `T1692.001`):**
   Watches Modbus write commands (`FC 05, 06, 15, 16`) sent to `plc-biw-conv-01` (`10.20.40.10:502`). It stays quiet when the engineering workstation (`10.20.40.30`) writes during the daily UTC maintenance window (`02:00:00Z–04:00:00Z`), and alerts if **either** an unexpected IP writes **or** the engineering workstation writes outside the maintenance window.
2. **Unexpected OT Discovery (`unexpected_ot_discovery` -> MITRE `T0846` / `T0846.001`):**
   Knows the approved inventory collector (`10.20.40.40`) is allowed to check the three documented cell hosts on port `502`. It alerts when any unapproved host probes `>= 3` IPs or `>= 3` ports on a host within `60s`, or when the inventory host itself leaves its baseline. `T0846` is used for multi-host discovery; `T0846.001` is attached **only** when the evidence specifically shows a multi-port scan on a host.

---

## End-to-End Alert Triage Walkthrough

1. **Alert (`detections/output/alerts.json` / Kibana `ot-alerts`):**
   `alrt-write-2328db3e4988` fires at `2026-10-14T02:45:12Z` (`rule_name`: *Unauthorized Modbus Write Policy Violation*, `source_ip`: `10.20.40.99`, `affected_plc_ip`: `10.20.40.10`, `telemetry_origin`: `synthetic`, `evidence_event_ids`: `["syn-evt-0005", "syn-evt-0006"]`, `correlation_ref`: `ref-unauth-src-write-001`).
2. **Supporting Telemetry (`ot-telemetry`):**
   Filtering Kibana on `correlation_ref: "ref-unauth-src-write-001" or telemetry.correlation_ref: "ref-unauth-src-write-001"` links `syn-evt-0005` (`10.20.40.99:55312 -> 10.20.40.10:502`, `FC 05` Write Single Coil, `coil 1 = 0`, `Transaction ID: 3001`) to `syn-evt-0006` (the PLC's echoed `FC 05` response on `Transaction ID: 3001`).
3. **Packet & Sensor Reference:**
   [docs/packet_walkthrough.md](docs/packet_walkthrough.md) shows how `Transaction Identifier`, `Protocol Identifier (0x0000)`, `Unit Identifier`, and `Function Code` align in Wireshark and Zeek `modbus.log`.
4. **Incident Report & Operations Escalation:**
   [docs/incident_report.md](docs/incident_report.md) separates **what telemetry shows** (command sent), **controller response** (`syn-evt-0006` confirmed protocol acceptance), and **unverified physical state** (whether the conveyor physically stopped), ending with a targeted verification question for Plant Operations before taking containment action.

---

## Validation Results

| Check | Basis | Observed Result |
| :--- | :--- | :--- |
| Fixture schema, unique IDs & label isolation (`load_and_validate.py`) | Offline synthetic fixtures (`17` events, `6` scenarios) | `VALIDATION PASSED` (`17` unique IDs, `0` label leaks) |
| Policy & discovery detections (`run_detections.py`) | Offline `fixture_validation` (`strip_labels` enforced) | `3` alerts (`alrt-write-2328db3e4988`, `alrt-write-5ba4aa3c853e`, `alrt-disc-b277cac79d2f`); `0` alerts on quiet scenarios; `0` duplicates on repeat run |
| Live OpenPLC v3 baseline + Zeek `7.0.5` + Suricata `7.0.8` (`benign_openplc.pcap`) | Live container PCAP capture (`10` Modbus transactions -> `50` normalized events) | `suricata -T` passed (`4` rules, `0` failed); `sid:9001001` & `sid:9001003` logged; `0` policy alerts on benign baseline |
| Live Elasticsearch & Kibana (`8.15.3`) ingest + dashboard filter | Live local containers (`http://127.0.0.1:9200`, `http://127.0.0.1:5601`) | `70` items indexed idempotently (`3` `ot-alerts`, `67` `ot-telemetry`); `7` Kibana saved objects imported; evidence filter verified (`alrt-write-2328db3e4988` -> `syn-evt-0005`/`syn-evt-0006`) |
| Automated unit test suite (`unittest discover -s .\validation -v`) | Offline fixtures, UTC boundary `[02:00:00, 04:00:00)`, Zeek 7/Suricata 7 parsers, Kibana NDJSON, bulk dry-run, OpenPLC loopback wire framing | All unit tests passing (`OK`) |

---

## Screenshots (Captured from Live Kibana `8.15.3` & OpenPLC v3)

### Kibana OT/ICS SOC Triage Dashboard
![Kibana OT/ICS SOC Triage Dashboard](docs/screenshots/kibana_triage_dashboard.png)

### Kibana Evidence Filter (`alrt-write-2328db3e4988` -> `syn-evt-0005` & `syn-evt-0006`)
![Kibana Evidence Filter for alrt-write-2328db3e4988](docs/screenshots/kibana_evidence_filter.png)

### OpenPLC v3 Conveyor Baseline Runtime (`ConveyorCellControl`)
![OpenPLC v3 ConveyorCellControl Running](docs/screenshots/openplc_running.png)

---

## Known Limitations

- **No Native Modbus Authentication:** Because Modbus/TCP lacks cryptographic identity, IP allowlists (`config/policy.json`) assume network-layer integrity (no IP spoofing inside `10.20.40.0/24`).
- **NATed Docker Bridge IPs on Live OpenPLC Capture:** When `benign_modbus_client.py` connects from the Windows host to `127.0.0.1:1502`, Docker bridge NAT maps the session to `172.19.0.1 -> 172.19.0.2:502`, so `suricata-offline.yaml` includes `172.16.0.0/12` in `PLC_SERVERS` alongside `10.20.40.10`.
- **Single-Cell Scope:** Thresholds and tag mappings (`openplc/tag_map.json`) model one conveyor cell (`CELL-BIW-02`) and would be parameterized per cell in a multi-line plant deployment.

---

## Three-Minute Interview Demo Script

- **0:00 – 0:45 | Architecture & Why OT Differs from IT:**
  Show the Mermaid diagram in [docs/topology.md](docs/topology.md). Explain `hmi-biw-01` (read-only), `ews-biw-01` (write-allowed only during `02:00–04:00Z`), `inv-ot-01` (approved census), and `plc-biw-conv-01`. Highlight why Suricata provides stateless protocol visibility (`ot-modbus-visibility.rules`) while context-dependent policy lives in one Python detection engine to avoid double-counting.
- **0:45 – 1:45 | Live Offline & OpenPLC Sensor Validation:**
  Run `python .\validation\load_and_validate.py` and `python .\detections\run_detections.py`. Point out that `fixture_metadata` is stripped before detection runs, `3` deterministic alerts are produced (`0` on quiet baselines, `0` duplicates on re-run), and show the live OpenPLC baseline (`benign_openplc.pcap` -> Zeek `modbus.log` + Suricata `eve.json` -> `0` alerts).
- **1:45 – 2:30 | Triage Pivot in Kibana (Alert -> Telemetry -> Packet):**
  Show `docs/screenshots/kibana_evidence_filter.png` (or live Kibana at `http://localhost:5601`), pivot from `alrt-write-2328db3e4988` via `correlation_ref: "ref-unauth-src-write-001"` to `syn-evt-0005` (`FC 05` request) and `syn-evt-0006` (echoed PLC response, `Transaction ID: 3001`), and reference [docs/packet_walkthrough.md](docs/packet_walkthrough.md).
- **2:30 – 3:00 | Incident Disposition & Plant Operations Safety:**
  Walk through [docs/incident_report.md](docs/incident_report.md): distinguish protocol acknowledgment (`syn-evt-0006`) from physical conveyor state (unverified), explain why you never blindly block or scan a live PLC, and read the specific two-part verification question sent to Plant Operations.
