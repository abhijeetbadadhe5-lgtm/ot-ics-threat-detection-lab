# Sensor Architecture: Zeek, Suricata, and Detection Layer Boundaries

## Dependency & Execution Status on Tested Host

During Milestone 2 verification on this Windows 11 host:
- **Supplied PCAP:** None supplied in repository/workspace.
- **Sensor & Packet Tools:** `docker`, `zeek`, `suricata`, and `tshark` are not installed (`CommandNotFoundException` / absent from standard paths).
- **WSL:** `wsl --list --verbose` returned `Wsl/E_ACCESSDENIED`.
- **Blocked Check:** Live execution of `sensors/run_offline_sensors.ps1` and `suricata -T` rule validation against a benign PCAP are **blocked** until run on a host with Docker (or native Zeek `7.0.5` / Suricata `7.0.8`) and a capture file.
- **Integrity Guarantee:** Synthetic fixture events (`fixtures/synthetic_modbus_events.json`) are **never** disguised as Zeek or Suricata logs. `sensors/native/` stays empty until real sensor output is generated.

---

## Native vs. Normalized Separation

| Layer | Location | Format | `telemetry_origin` | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Native Zeek Output** | `sensors/native/zeek/conn.log`, `modbus.log` | Zeek TSV / JSON | N/A (raw) | Ground-truth connection state (`SF`, `S0`, `REJ`) and Modbus protocol transactions |
| **Native Suricata Output** | `sensors/native/suricata/eve.json` | Suricata EVE JSON | N/A (raw) | Stateless protocol visibility alerts (`sid:9001001–9001004`) and Modbus app-layer logs |
| **Normalized Sensor Events** | `sensors/normalized/sensor_events.json` | Normalized JSON | `"zeek"` or `"suricata"` | Unified schema consumed by Milestone 3 detections alongside—but distinct from—fixtures |
| **Synthetic Fixtures** | `fixtures/synthetic_modbus_events.json` | Labeled JSON | `"synthetic"` | Reproducible offline attack/benign test suite with isolated `fixture_metadata` |

---

## Protocol Visibility vs. Policy Violation (Avoiding Double-Counting)

A common mistake in OT SOC engineering is encoding the same policy check in both Suricata rules and SIEM/Python analytics—causing **two alerts for one incident** and brittle maintenance when maintenance windows or IP allowlists change.

In this lab, responsibilities are strictly divided:

1. **Suricata Layer = Stateless Protocol Visibility (`sensors/suricata/rules/ot-modbus-visibility.rules`)**
   - Answers: *"Did Modbus/TCP traffic or a Modbus write function code (`FC 05/06/15/16`) cross the wire toward `10.20.40.10:502`?"*
   - Suricata logs an informational visibility record (`OT VISIBILITY ...`) without embedding time-of-day maintenance schedules or asset role lists.
   - Against benign traffic (e.g., an approved `ews-biw-01` write during `02:00–04:00Z`), `sid:9001003` confirms visibility—it is **not** treated as a security incident on its own.

2. **Zeek Layer = Connection & Protocol Context (`conn.log` + `modbus.log`)**
   - Answers: *"Which TCP sessions completed (`SF`) vs. failed (`S0`/`REJ`), and which Modbus function codes/transactions occurred per session `uid`?"*

3. **Milestone 3 Detection Layer = Single Source of Policy Truth (`detections/`)**
   - Context-dependent rules (source IP allowlists, UTC maintenance window `[02:00:00Z, 04:00:00Z)`, and multi-host/port discovery thresholds) live **only** in the Milestone 3 detection engine.
   - Result: One unauthorized write generates **one policy alert** in the detection layer, supported by raw Suricata visibility and Zeek `conn.log`/`modbus.log` evidence—never double-counted.
