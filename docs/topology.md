# Cell Topology, Asset Inventory, and Maintenance Write Policy

## Scenario Context

- **Fictional Site:** Veloce Motors Assembly — Plant East (Fictional Demo Environment)
- **OT Cell:** Body-in-White Line 2, Subframe Transfer Cell (`CELL-BIW-02`)
- **OT Cell Subnet:** `10.20.40.0/24` (Purdue Level 1–2 Cell Control Network)
- **Timezone Standard:** All timestamps, maintenance windows, and event logs use **UTC (`Z`)**.

## Network & Communication Topology

```mermaid
flowchart LR
    subgraph L2["Purdue Level 2 — Cell Supervisory & Operations (10.20.40.0/24)"]
        HMI["hmi-biw-01<br/>10.20.40.20<br/>Operator HMI"]
        EWS["ews-biw-01<br/>10.20.40.30<br/>Engineering Workstation"]
        INV["inv-ot-01<br/>10.20.40.40<br/>Approved Inventory Host"]
        ROGUE["Unregistered / Unexpected Host<br/>e.g. 10.20.40.99 / 10.20.40.155<br/>(Policy Violation Examples)"]
    end

    subgraph NET["Cell Industrial Switch (SPAN / Mirror Port)"]
        SW["Industrial Managed Switch<br/>Passive TAP / SPAN to Offline Sensor"]
    end

    subgraph L1["Purdue Level 1 — Basic Control"]
        PLC["plc-biw-conv-01<br/>10.20.40.10:502 (TCP)<br/>Unit ID 1 — Conveyor PLC"]
    end

    HMI -->|"TCP/502 Read-Only Polling<br/>FC 01, 03, 04 (24x7)"| SW
    EWS -->|"TCP/502 Maintenance Writes<br/>FC 05, 06, 15, 16 (02:00-04:00 UTC only)"| SW
    INV -->|"Approved Scheduled Inventory<br/>Known Asset Census (01:00 UTC)"| SW
    ROGUE -.->|"Unauthorized Write /<br/>Unexpected Discovery"| SW
    SW --> PLC
```

## Asset Inventory

| Hostname | IP Address | Role | Purdue Level | Expected Protocol / Ports | Allowed Modbus Operations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `plc-biw-conv-01` | `10.20.40.10` | Conveyor Cell PLC (Modbus/TCP Server, Unit ID `1`) | Level 1 | TCP/502 (Server) | Responds to authorized reads/writes for conveyor motor coils & speed registers |
| `hmi-biw-01` | `10.20.40.20` | Operator HMI Station (Modbus/TCP Client) | Level 2 | Ephemeral -> TCP/502 | **Read-only** polling: `FC 01` (Read Coils), `FC 03` (Read Holding Registers), `FC 04` (Read Input Registers) |
| `ews-biw-01` | `10.20.40.30` | Engineering Workstation (Modbus/TCP Client) | Level 2 | Ephemeral -> TCP/502 | Read functions anytime; **Write functions** (`FC 05`, `FC 06`, `FC 15`, `FC 16`) **only** inside maintenance window |
| `inv-ot-01` | `10.20.40.40` | Approved OT Asset Inventory Collector | Level 2 | Ephemeral -> TCP/502 (known assets only) | Periodic scheduled census (`FC 43` Read Device ID / baseline connect check) against allowlisted cell assets |

## Expected Client-to-PLC Communication

1. **Continuous Operator Monitoring (`hmi-biw-01` -> `plc-biw-conv-01`):**
   - The HMI polls `10.20.40.10:502` on a steady interval during production and idle periods.
   - Only read function codes (`FC 01`, `FC 02`, `FC 03`, `FC 04`) are expected from `10.20.40.20`.
   - The HMI in this cell monitors conveyor motor run coil (`00001`), line speed setpoint (`40001`), and fault/part-count registers (`40002`–`40004`). It does **not** issue direct engineering parameter writes over Modbus/TCP.

2. **Scheduled Engineering Changes (`ews-biw-01` -> `plc-biw-conv-01`):**
   - Parameter tuning, coil forcing, or setpoint adjustments over Modbus/TCP are restricted to `10.20.40.30`.
   - Engineering writes are only permitted during the scheduled maintenance window.

3. **Approved Asset Inventory (`inv-ot-01` -> Allowlisted Assets):**
   - `10.20.40.40` conducts a low-rate, predictable census against the three documented cell hosts (`10.20.40.10`, `10.20.40.20`, `10.20.40.30`) on approved ports (`502` for PLC; baseline reachability on known hosts).
   - It does **not** sweep unallocated IP ranges or non-OT ports (`22`, `102`, `44818`, `80`).

## Maintenance Write Policy

- **Maintenance Window (UTC):** Daily `02:00:00Z` to `04:00:00Z` (inclusive of start `02:00:00Z`, exclusive of end `04:00:00Z` — i.e., `02:00:00Z <= ts < 04:00:00Z`).
- **Authorized Write Source(s):** `10.20.40.30` (`ews-biw-01`) only.
- **Authorized Write Target(s):** `10.20.40.10` (`plc-biw-conv-01`) on TCP/502, Unit ID `1`.
- **Controlled Write Function Codes:**
  - `FC 05` (`0x05`): Write Single Coil
  - `FC 06` (`0x06`): Write Single Register
  - `FC 15` (`0x0F`): Write Multiple Coils
  - `FC 16` (`0x10`): Write Multiple Registers
- **Policy Violation Conditions (Alert Triggers):**
  1. Any Modbus write function code sent to `plc-biw-conv-01` from a source IP not in the write allowlist (even during the maintenance window).
  2. Any Modbus write function code sent from `ews-biw-01` outside `02:00:00Z–04:00:00Z` UTC.
  3. Unapproved host probing multiple IPs or non-baseline ports outside the approved inventory host baseline.
