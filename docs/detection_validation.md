# Detection Logic, Evidence Model, and Validation Results (Milestone 3)

## Overview

All context-dependent detection logic runs in `detections/engine.py` over sanitized normalized events (`event_id`, `telemetry_origin`, `timestamp`, `telemetry`). `fixture_metadata` is stripped prior to rule execution (`sanitize_event_for_detection`), guaranteeing zero label leakage.

Configuration is loaded from readable JSON files:
- [config/assets.json](../config/assets.json) — OT cell asset inventory (`10.20.40.10`, `10.20.40.20`, `10.20.40.30`, `10.20.40.40`)
- [config/policy.json](../config/policy.json) — `authorized_write_sources`, UTC `maintenance_window_utc` (`[02:00:00, 04:00:00)`), `approved_inventory_sources`, `approved_inventory_targets`, `approved_inventory_ports`, and `discovery_policy` thresholds (`window_seconds: 60`, `unique_target_ips_threshold: 3`, `unique_target_ports_threshold: 3`)

---

## Detection Rules & Attached Evidence

### 1. `modbus_unauthorized_write` — Unauthorized Modbus Write Policy Violation
- **Trigger:** Client-to-PLC Modbus request (`direction == "request"`) targeting `protected_plc_ips` (`10.20.40.10`) on TCP/`502` using a controlled write function code (`FC 05, 06, 15, 16`) where **either**:
  - `src_ip` is not in `authorized_write_sources` (`["10.20.40.30"]`), **or**
  - event UTC time-of-day is outside `[02:00:00, 04:00:00)`.
- **Attached Evidence & Reason:**
  - `evidence_event_ids`: request event ID plus matching PLC response event ID (paired via `related_event_ids` or `correlation_ref` + `transaction_id` + `function_code`).
  - `evidence_summary`: `function_code`, `function_name`, `unit_id`, `transaction_id`, target coil/register/value, `controller_response_observed` (`true`/`false`), `src_authorized`, `in_maintenance_window`.
  - `reason`: Explicit policy failure string naming the source IP/hostname, target PLC, function code, and failed condition.
- **MITRE ATT&CK for ICS Mapping:**
  - **`T1692.001`** — Mapped when unauthorized Modbus write command evidence violates the write allowlist or maintenance window policy.
  - **Basis Distinction:** `validation_basis` is tagged `"fixture_validation"` for `telemetry_origin == "synthetic"` and `"pcap_validation"` for `telemetry_origin in ("zeek", "suricata")`.

### 2. `unexpected_ot_discovery` — Unexpected OT Discovery Outside Inventory Baseline
- **Trigger:**
  - **Non-inventory source:** Outbound connection attempts within a `60s` sliding window reaching `>= 3` distinct target IPs **or** `>= 3` distinct ports on a single host.
  - **Approved inventory source (`10.20.40.40`):** Any connection outside `approved_inventory_targets` or `approved_inventory_ports` (`502`).
- **Attached Evidence & Reason:**
  - `evidence_event_ids`: All event IDs in the triggering burst (or baseline deviation).
  - `evidence_summary`: `distinct_target_ips`, `distinct_target_ports`, `max_ports_on_single_host`, `most_probed_host`, `conn_states_observed`, `burst_span_seconds`, `event_count`.
- **MITRE ATT&CK for ICS Mapping (`T0846` vs. `T0846.001`):**
  - **`T0846` (Remote System Discovery):** Applied when evidence supports multi-host enumeration (`distinct_target_ips >= 2`).
  - **`T0846.001` (Port Scan):** Applied **only** when evidence specifically shows multi-port scanning on a target host (`max_ports_on_single_host >= 3`). A single-port host sweep (`10.20.40.10:502`, `.11:502`, `.12:502`) maps solely to `T0846`, never `T0846.001`.

---

## Expected vs. Observed Validation Results

### Fixture Scenarios (`fixtures/synthetic_modbus_events.json`, `validation_basis: fixture_validation`)

| Scenario / Ref | Expected | Observed | Observed Alert ID & MITRE |
| :--- | :--- | :--- | :--- |
| `normal_hmi_polling` (`ref-hmi-poll-001`) | Quiet (0 alerts) | Quiet (0 alerts) | — |
| `approved_maintenance_write` (`ref-maint-write-001`) | Quiet (0 alerts) | Quiet (0 alerts) | — |
| `approved_inventory_activity` (`ref-inv-census-001`) | Quiet (0 alerts) | Quiet (0 alerts) | — |
| `write_unexpected_source` (`ref-unauth-src-write-001`) | 1 alert (`modbus_unauthorized_write`) | 1 alert (`syn-evt-0005`, `syn-evt-0006`) | `alrt-write-2328db3e4988` (`T1692.001`) |
| `write_outside_maintenance_window` (`ref-out-of-window-write-001`) | 1 alert (`modbus_unauthorized_write`) | 1 alert (`syn-evt-0007`, `syn-evt-0008`) | `alrt-write-5ba4aa3c853e` (`T1692.001`) |
| `unexpected_discovery_activity` (`ref-disc-sweep-001`) | 1 alert (`unexpected_ot_discovery`) | 1 alert (`syn-evt-0012`..`0017`) | `alrt-disc-b277cac79d2f` (`T0846`, `T0846.001`) |

### Boundary, Idempotency, and Mapping Specificity Checks (`validation/test_detections.py`)

| Test Case | Expected | Observed |
| :--- | :--- | :--- |
| Maintenance window `01:59:59Z` (1s before open) | Alert (1) | Alert (1) — PASS |
| Maintenance window `02:00:00Z` (start inclusive) | Quiet (0) | Quiet (0) — PASS |
| Maintenance window `03:59:59Z` (1s before close) | Quiet (0) | Quiet (0) — PASS |
| Maintenance window `04:00:00Z` (end exclusive) | Alert (1) | Alert (1) — PASS |
| Repeated CLI imports (2 consecutive runs) | 3 unique alerts (no duplicates) | `Total Stored Alerts (post-dedup): 3` — PASS |
| Host-only sweep (3 IPs on port 502) | `T0846` only | `['T0846']` — PASS |
| Single-host port scan (3 ports on `10.20.40.10`) | `T0846.001` only | `['T0846.001']` — PASS |
| Zeek-origin write event | `validation_basis == "pcap_validation"` | `pcap_validation` — PASS |
| Live OpenPLC PCAP baseline (`benign_openplc.pcap`, `50` Zeek/Suricata events) | Quiet (`0` alerts) | `Alerts Generated: 0` (`pcap_validation`) — PASS |
