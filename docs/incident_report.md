# OT SOC Incident Report — Unauthorized Modbus Coil Write (`alrt-write-2328db3e4988`)

| Field | Value |
| :--- | :--- |
| **Incident / Alert ID** | `alrt-write-2328db3e4988` |
| **Event Timestamp (UTC)** | `2026-10-14T02:45:12Z` |
| **Rule Triggered** | `modbus_unauthorized_write` (*Unauthorized Modbus Write Policy Violation*) |
| **Severity / Priority** | High (OT Level 1 Control Write Violation) |
| **Source** | `10.20.40.99:55312` (`unregistered` host — not in `config/assets.json`) |
| **Affected PLC** | `plc-biw-conv-01` (`10.20.40.10:502`, Unit ID `1`, `CELL-BIW-02`) |
| **Evidence Event IDs** | `syn-evt-0005` (request), `syn-evt-0006` (response) — `correlation_ref: ref-unauth-src-write-001` |
| **Telemetry Origin / Basis** | `synthetic` (`fixture_validation`) |
| **MITRE ATT&CK for ICS** | `T1692.001` (*Unauthorized Command Message — Lab Policy Mapping*) |
| **Current Disposition** | **Suspicious — Pending Plant Operations Verification** |

---

## 1. What the Telemetry Shows

At `2026-10-14T02:45:12Z` (during the scheduled maintenance window `[02:00:00, 04:00:00)` UTC), an **unregistered IP address (`10.20.40.99:55312`)** established a completed TCP connection (`conn_state: SF`) to `plc-biw-conv-01` (`10.20.40.10:502`) and transmitted a Modbus/TCP **Write Single Coil (`FC 05`)** request (`syn-evt-0005`, `Transaction ID: 3001`, `Unit ID: 1`, `coil_address: 1`, `value: 0`).

Under `config/policy.json`, only `ews-biw-01` (`10.20.40.30`) is authorized to issue Modbus write commands (`FC 05, 06, 15, 16`). Even though the timestamp fell within the daily maintenance window, `10.20.40.99` is absent from both `authorized_write_sources` and the cell asset inventory.

## 2. Controller Response Availability

**Controller response is available (`controller_response_observed: true`).**
Supporting event `syn-evt-0006` (`10.20.40.10:502 -> 10.20.40.99:55312`, `correlation_ref: ref-unauth-src-write-001`, matching `Transaction ID: 3001` and `FC 05`) shows a normal Modbus/TCP echo response from `plc-biw-conv-01` with `coil_address: 1`, `value: 0`, and no Modbus exception flag (`0x85`). This confirms the PLC received, parsed, and acknowledged the write command at the Modbus protocol layer.

## 3. Independent Verification of Physical Process State

**Physical process state has NOT been independently verified.**
Network and Modbus telemetry only prove packet delivery and PLC protocol-layer acknowledgment. Telemetry alone cannot confirm whether:
- the conveyor motor/interlock coil (`coil 1`) physically transitioned to `0` (`STOP`) or remained overridden by local `HAND/LOCAL` panel controls or hardwired safety interlocks, or
- an authorized technician plugged in a spare maintenance laptop without updating IP reservations during the `02:00–04:00Z` window.

## 4. Escalation to Plant Operations

**Escalation Target:** `CELL-BIW-02` Shift Maintenance Supervisor & Plant OT Controls Engineer  
**Operational Safety Guardrail:** Do **not** actively scan, reset, or block `10.20.40.10` or `10.20.40.99` on the cell switch before Plant Operations confirms cell safety state.

**Escalation Message & Specific Verification Question:**
> *"OT SOC observed an unauthorized Modbus `FC 05` Write Single Coil (`coil 1 = 0`, `Transaction ID 3001`) sent from unregistered IP `10.20.40.99` to `plc-biw-conv-01` (`10.20.40.10`) at `02:45:12Z`, with an echoed PLC protocol acknowledgment (`syn-evt-0006`). Please verify two items before we isolate `10.20.40.99`: **(1) Was any maintenance laptop or temporary engineering device authorized on `CELL-BIW-02` at `02:45Z`?** and **(2) Checking the local HMI (`hmi-biw-01`) or physical cell panel, did conveyor motor/interlock coil `1` actually transition to `0` (STOP) or experience an unexpected halt?**"*
