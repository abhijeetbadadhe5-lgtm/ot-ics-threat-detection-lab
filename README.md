<div align="center">

# 🛡️ OT/ICS Threat Detection Lab

### A reproducible defensive monitoring and SOC triage workspace for Modbus/TCP environments

**Validate OT telemetry · Isolate protocol visibility vs. policy · Map MITRE ATT&CK for ICS · Triage alerts in Kibana**

![Python 3.15](https://img.shields.io/badge/Python-3.15-3776AB?logo=python&logoColor=white)
![Modbus/TCP](https://img.shields.io/badge/Protocol-Modbus%2FTCP-1F6FEB)
![Zeek 7.0.5](https://img.shields.io/badge/Zeek-7.0.5-008080)
![Suricata 7.0.8](https://img.shields.io/badge/Suricata-7.0.8-D9534F)
![Elasticsearch 8.15.3](https://img.shields.io/badge/Elasticsearch-8.15.3-005571?logo=elasticsearch&logoColor=white)
![Kibana 8.15.3](https://img.shields.io/badge/Kibana-8.15.3-005571?logo=kibana&logoColor=white)
![OpenPLC v3](https://img.shields.io/badge/OpenPLC-v3-2E7D32)
![Status](https://img.shields.io/badge/Status-Local%20Demo%20%7C%20Verified-brightgreen)

**[Overview](#overview) · [Features](#key-features) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Setup](#getting-started) · [Triage](#end-to-end-alert-triage-walkthrough)**

</div>

---

## Overview

**OT/ICS Threat Detection Lab** is a self-contained, defensive industrial cybersecurity lab centered on a fictional automotive Body-in-White conveyor cell (`CELL-BIW-02`). Because Modbus/TCP (`TCP/502`) has no native authentication or authorization, any host reaching a PLC can issue coil or register writes. This project demonstrates how an OT Security Operations Center (SOC) separates expected HMI polling from unauthorized control writes and network discovery—allowing a reviewer to follow a single alert from **Kibana -> supporting telemetry -> Wireshark/Zeek packet evidence -> an operational escalation to Plant Operations**.

> **Scope & Disclaimer:** All plant names, cell identifiers, hostnames, and IP addresses (`10.20.40.0/24`) are fictional. No employer data or active attack tooling is included. The offline demo runs from a clean checkout using Python 3's standard library only—no Docker, OpenPLC, or live SIEM required.

## Key features

| Capability | What the lab provides |
| --- | --- |
| 📄 Labeled OT fixtures | `17` fixed-UTC events across `6` scenarios with strict isolation between `telemetry` and `fixture_metadata` (`0` label leakage). |
| 🔎 Passive sensor pipeline | Offline PCAP replay with pinned Zeek `7.0.5` (`conn.log`, `modbus.log`) and Suricata `7.0.8` (`eve.json`), kept strictly distinct from synthetic fixtures. |
| 🛡️ Visibility vs. policy | Suricata rules (`sid:9001001–9001004`) provide stateless protocol visibility while context-aware policy runs in one Python detection layer to avoid double-counting. |
| 🎯 MITRE ATT&CK for ICS | Maps unauthorized Modbus writes to `T1692.001` and distinguishes multi-host discovery (`T0846`) from single-host port scans (`T0846.001`), tagging `fixture_validation` vs. `pcap_validation`. |
| 📊 Kibana SOC triage | Single-node Elasticsearch + Kibana `8.15.3` stack with idempotent `_id` ingestion, alert timeline, origin breakdown, and `correlation_ref` evidence pivoting. |
| ⚙️ Isolated OpenPLC baseline | Runs an IEC 61131-3 conveyor program (`ConveyorCellControl`) in OpenPLC v3 with a benign stdlib Modbus/TCP client to verify zero false positives on normal operations. |

## Screenshots

Captured directly from the running Kibana `8.15.3` and OpenPLC v3 instances on Windows.

### Kibana OT/ICS SOC triage dashboard

![Kibana OT/ICS SOC Triage Dashboard showing alert timeline, origin breakdown, triage table, and supporting telemetry](docs/screenshots/kibana_triage_dashboard.png)

| Evidence filter (`alrt-write-2328db3e4988`) | OpenPLC v3 conveyor runtime (`ConveyorCellControl`) |
| :---: | :---: |
| ![Kibana filtered view isolating alrt-write-2328db3e4988 with request syn-evt-0005 and response syn-evt-0006](docs/screenshots/kibana_evidence_filter.png) | ![OpenPLC v3 dashboard running ConveyorCellControl on Modbus/TCP port 502](docs/screenshots/openplc_running.png) |

## Architecture

### Cell network & policy topology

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

### Detection & triage pipeline

```mermaid
flowchart LR
    SRC1["Synthetic Fixtures<br/>(telemetry_origin: synthetic)"] --> NORM["Sanitized Normalized Telemetry<br/>(Labels Stripped)"]
    PLC_LIVE["OpenPLC v3 + Benign Client<br/>(benign_openplc.pcap)"] --> SENS["Zeek 7.0.5 + Suricata 7.0.8<br/>(Native Logs)"]
    SENS --> NORM
    NORM --> DET["Python Detection Engine<br/>(Policy + Discovery + Dedup)"]
    DET --> ES["Elasticsearch 8.15.3<br/>(ot-alerts & ot-telemetry)"]
    ES --> KBN["Kibana 8.15.3<br/>(SOC Triage Dashboard)"]
```

## Technology stack

| Layer | Technology |
| --- | --- |
| OT Simulation | OpenPLC v3 (IEC 61131-3 Structured Text), stdlib Modbus/TCP client |
| Passive Sensors | Zeek `7.0.5` (`conn.log`, `modbus.log`), Suricata `7.0.8` (`eve.json`) |
| Detection & Validation | Python `3.15` (standard library only), `unittest` (`24` automated tests) |
| SIEM & Visualization | Elasticsearch `8.15.3`, Kibana `8.15.3` (Saved Objects NDJSON) |
| Packaging & Host | Docker Desktop (`Docker Compose`), Windows PowerShell 5.1 |

## Repository structure

| Path | Purpose |
| --- | --- |
| [`config/`](config/) | Cell asset inventory ([`assets.json`](config/assets.json)) and UTC maintenance/discovery policy ([`policy.json`](config/policy.json)) |
| [`fixtures/`](fixtures/) | Schema specification ([`schema.json`](fixtures/schema.json)) and labeled synthetic events ([`synthetic_modbus_events.json`](fixtures/synthetic_modbus_events.json)) |
| [`sensors/`](sensors/) | Pinned Zeek/Suricata offline runner, visibility rules, and native-to-normalized parser ([`normalize_sensors.py`](sensors/normalize_sensors.py)) |
| [`detections/`](detections/) | Context-aware detection engine ([`engine.py`](detections/engine.py)), deduplicating CLI ([`run_detections.py`](detections/run_detections.py)), and alert output |
| [`siem/`](siem/) | Single-node ELK `8.15.3` compose, index templates, idempotent bulk ingest ([`ingest_to_es.py`](siem/ingest_to_es.py)), and Kibana dashboard NDJSON |
| [`openplc/`](openplc/) | Isolated OpenPLC v3 compose, conveyor ST program ([`conveyor_cell.st`](openplc/conveyor_cell.st)), tag map, and benign Modbus/TCP client |
| [`docs/`](docs/) | Topology, sensor architecture, packet walkthrough, detection validation, incident report, and live screenshots |
| [`validation/`](validation/) | Fixture validator CLI ([`load_and_validate.py`](validation/load_and_validate.py)) and `24` unit tests across all 5 milestones |

## Detection logic in plain English

1. **Unauthorized Modbus Write (`modbus_unauthorized_write` → MITRE `T1692.001`):**
   Watches Modbus write commands (`FC 05, 06, 15, 16`) sent to `plc-biw-conv-01` (`10.20.40.10:502`). Normal HMI polling (`FC 01, 03, 04`) and authorized engineering writes from `10.20.40.30` during the daily UTC maintenance window `[02:00:00Z, 04:00:00Z)` stay quiet. Any write from an unexpected IP or outside that UTC window triggers an alert paired with the PLC's response event.
2. **Unexpected OT Discovery (`unexpected_ot_discovery` → MITRE `T0846` / `T0846.001`):**
   Allows the scheduled inventory host (`10.20.40.40`) to check the three documented cell hosts on port `502`. Alerts when any unapproved host probes `>= 3` target IPs (`T0846`) or `>= 3` ports on a single host (`T0846.001`) within `60s`, or when the inventory host deviates from its baseline.

## Getting started

### Option 1: Offline clean checkout (Python 3 only, no Docker required)

Run from the repository root in Windows PowerShell:

```powershell
# 1. Validate synthetic fixture schema, unique IDs, and label isolation
python .\validation\load_and_validate.py

# 2. Check native sensor pipeline (never substitutes synthetic fixtures)
python .\sensors\normalize_sensors.py

# 3. Run detections twice to confirm idempotent deduplication (3 alerts total)
python .\detections\run_detections.py --reset-output
python .\detections\run_detections.py

# 4. Build and verify the Elasticsearch bulk ingest payload offline
python .\siem\ingest_to_es.py --dry-run

# 5. Run all 24 validation unit tests
python -m unittest discover -s .\validation -v
```

### Option 2: Live stack (OpenPLC + Zeek/Suricata + Elasticsearch + Kibana)

Requires Docker Desktop. Start the SIEM and OpenPLC containers:

```powershell
docker compose -f .\siem\docker-compose.yml up -d
docker compose -f .\openplc\docker-compose.yml up -d --build
```

Run benign OpenPLC polling, replay the PCAP through Zeek `7.0.5` and Suricata `7.0.8`, and ingest into Elasticsearch + Kibana:

```powershell
python .\openplc\benign_modbus_client.py --host 127.0.0.1 --port 1502 --poll-cycles 3 --approved-setpoint 1300
powershell -ExecutionPolicy Bypass -File .\sensors\run_offline_sensors.ps1 -PcapPath .\sensors\native\benign_openplc.pcap
python .\sensors\normalize_sensors.py --require-native
python .\detections\run_detections.py --input .\sensors\normalized\sensor_events.json --output .\detections\output\openplc_baseline_alerts.json --reset-output
python .\siem\ingest_to_es.py --import-dashboard
```

- **OpenPLC Web UI:** `http://127.0.0.1:8080` (username: `openplc`, password: `openplc`)
- **Kibana Triage Dashboard:** `http://127.0.0.1:5601/app/dashboards#/view/ot-soc-triage-dashboard` (no login required locally)

## End-to-end alert triage walkthrough

1. **Alert (`ot-alerts`):** `alrt-write-2328db3e4988` fires at `2026-10-14T02:45:12Z` (`rule_name`: *Unauthorized Modbus Write Policy Violation*, `source_ip`: `10.20.40.99`, `affected_plc_ip`: `10.20.40.10`, `evidence_event_ids`: `["syn-evt-0005", "syn-evt-0006"]`).
2. **Evidence Pivot (`ot-telemetry`):** Filtering Kibana on `correlation_ref: "ref-unauth-src-write-001" or telemetry.correlation_ref: "ref-unauth-src-write-001"` links `syn-evt-0005` (`FC 05` Write Single Coil, `coil 1 = 0`, `Transaction ID: 3001`) to `syn-evt-0006` (the PLC's echoed `FC 05` response).
3. **Packet Reference:** [`docs/packet_walkthrough.md`](docs/packet_walkthrough.md) explains how Wireshark MBAP headers (`Transaction Identifier`, `Protocol Identifier: 0x0000`, `Unit Identifier`) and PDU fields map to Zeek `modbus.log`.
4. **Incident Report & Escalation:** [`docs/incident_report.md`](docs/incident_report.md) separates what telemetry proves, confirms controller protocol acceptance (`syn-evt-0006`), notes that physical conveyor state is **not independently verified**, and asks Plant Operations a targeted verification question before taking containment action.

## Validation results

| Check | Basis | Observed result |
| --- | --- | --- |
| Fixture schema & label isolation | Offline synthetic suite (`17` events, `6` scenarios) | `VALIDATION PASSED` (`17` unique IDs, `0` label leaks) |
| Policy & discovery detections | `fixture_validation` (`strip_labels` enforced) | `3` deduplicated alerts; `0` alerts on quiet baselines |
| Live OpenPLC + Zeek `7.0.5` + Suricata `7.0.8` | Live container PCAP (`benign_openplc.pcap`, `50` events) | `suricata -T` passed (`4` rules); `sid:9001001`/`9001003` logged; `0` policy alerts |
| Live Elasticsearch & Kibana `8.15.3` | Local Docker containers (`9200` / `5601`) | `70` docs indexed (`3` alerts + `67` telemetry); `7` saved objects imported; filter verified |
| Automated test suite | `unittest discover -s .\validation -v` | `Ran 24 tests` — `OK` (`0` failures, `0` skipped) |

### Three-minute interview demo script

- **0:00 – 0:45 | Cell topology & visibility boundary:** Walk through [`docs/topology.md`](docs/topology.md) and explain why Suricata logs stateless Modbus visibility while policy checks live in one Python detection layer.
- **0:45 – 1:45 | Offline & OpenPLC validation:** Run `load_and_validate.py` and `run_detections.py` twice to prove zero label leakage, UTC boundary precision, and alert deduplication alongside the quiet `benign_openplc.pcap` baseline.
- **1:45 – 2:30 | Kibana alert-to-evidence pivot:** Show `alrt-write-2328db3e4988` filtered down to `syn-evt-0005` (`FC 05` request) and `syn-evt-0006` (echoed PLC response) via `correlation_ref`.
- **2:30 – 3:00 | Safe OT incident disposition:** Present [`docs/incident_report.md`](docs/incident_report.md)—explaining why protocol acknowledgment does not prove physical conveyor state and why Plant Operations verifies the cell before network isolation.

## Project scope and limitations

- **Local lab scope:** Elasticsearch and Kibana run with security disabled (`xpack.security.enabled=false`) for local demonstration only; production deployments require TLS, RBAC, and network segmentation.
- **No native Modbus authentication:** IP allowlists assume network-layer integrity inside `10.20.40.0/24`.
- **Docker bridge NAT on live capture:** Host-to-OpenPLC test traffic traverses Docker bridge NAT (`172.19.0.1 -> 172.19.0.2:502`), so [`suricata-offline.yaml`](sensors/suricata/suricata-offline.yaml) includes `172.16.0.0/12` in `PLC_SERVERS` alongside `10.20.40.10`.
- **Single-cell model:** Tag mappings ([`openplc/tag_map.json`](openplc/tag_map.json)) and thresholds target one cell (`CELL-BIW-02`).

## Author

**Abhijeet Badadhe**  
Cybersecurity student and developer

[GitHub profile](https://github.com/abhijeetbadadhe5-lgtm) · [OT/ICS Threat Detection Lab](https://github.com/abhijeetbadadhe5-lgtm/ot-ics-threat-detection-lab)

---

<div align="center"><sub>OT/ICS Threat Detection Lab — Reproducible Modbus/TCP monitoring, sensor visibility, and safe OT SOC triage.</sub></div>
