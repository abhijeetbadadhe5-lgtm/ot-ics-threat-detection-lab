# Modbus/TCP Packet Walkthrough (Wireshark Field Reference)

This walkthrough explains how to inspect a Modbus/TCP request/response transaction in Wireshark and map those packet fields to Zeek `modbus.log` and our normalized telemetry (`syn-evt-0001`/`0002` and `syn-evt-0003`/`0004`).

## Useful Wireshark Display Filters

- All Modbus/TCP traffic: `modbus` or `mbtcp`
- Traffic to/from conveyor PLC: `ip.addr == 10.20.40.10 && tcp.port == 502`
- Isolate a single transaction pair: `mbtcp.trans_id == 1041`
- Find write function codes (`FC 05, 06, 15, 16`): `modbus.func_code in {5, 6, 15, 16}`

---

## Walkthrough 1: Normal HMI Read (`FC 03` — Read Holding Registers)

Corresponds to `syn-evt-0001` (request) and `syn-evt-0002` (response).

### 1. Request Packet (`hmi-biw-01` `10.20.40.20:51420` -> `plc-biw-conv-01` `10.20.40.10:502`)

**TCP Payload Bytes (12 bytes total):**
`04 11  00 00  00 06  01  03  9C 41  00 04`

| Layer in Wireshark Packet Details | Field Name | Hex Bytes | Decoded Value | SOC Analyst Meaning |
| :--- | :--- | :--- | :--- | :--- |
| **Modbus/TCP (MBAP Header)** | `Transaction Identifier` (`mbtcp.trans_id`) | `04 11` | `1041` | Pairs this exact request with the PLC's response (`1041`). |
| **Modbus/TCP (MBAP Header)** | `Protocol Identifier` (`mbtcp.prot_id`) | `00 00` | `0` | `0x0000` identifies standard Modbus protocol. |
| **Modbus/TCP (MBAP Header)** | `Length` (`mbtcp.len`) | `00 06` | `6` | 6 bytes follow (`Unit ID` 1B + `PDU` 5B). |
| **Modbus/TCP (MBAP Header)** | `Unit Identifier` (`mbtcp.unit_id`) | `01` | `1` | Targets PLC Unit ID `1`. |
| **Modbus (PDU)** | `Function Code` (`modbus.func_code`) | `03` | `3 (Read Holding Registers)` | Read-only operation (safe under HMI policy). |
| **Modbus (PDU)** | `Reference Number` (`modbus.reference_num`) | `9C 41` | `40001` | Starting register address (`40001` = speed setpoint). |
| **Modbus (PDU)** | `Word Count` (`modbus.word_cnt`) | `00 04` | `4` | Reading 4 consecutive 16-bit registers (`40001–40004`). |

### 2. Response Packet (`plc-biw-conv-01` `10.20.40.10:502` -> `hmi-biw-01` `10.20.40.20:51420`)

**TCP Payload Bytes (17 bytes total):**
`04 11  00 00  00 0B  01  03  08  04 E2  00 01  00 00  00 2A`

- **`Transaction Identifier`:** `0x0411` (`1041`) — matches the request! If you right-click -> *Follow -> TCP Stream* or filter `mbtcp.trans_id == 1041`, both frames appear together.
- **`Function Code`:** `0x03` (`Read Holding Registers`) — normal response (an exception response would have the high bit set: `0x83`).
- **`Byte Count`:** `0x08` (`8` bytes = 4 registers × 2 bytes each).
- **Register Values:** `0x04E2` (`1250` speed setpoint), `0x0001` (run status), `0x0000` (fault code), `0x002A` (`42` part count).

---

## Walkthrough 2: Engineering Write (`FC 06` — Write Single Register)

Corresponds to `syn-evt-0003` (request) and `syn-evt-0004` (response).

### 1. Request (`10.20.40.30:52110` -> `10.20.40.10:502`)
`07 D1  00 00  00 06  01  06  9C 41  04 E2`

- `Transaction Identifier`: `0x07D1` (`2001`)
- `Protocol Identifier`: `0x0000`
- `Length`: `6`
- `Unit Identifier`: `1`
- `Function Code`: `0x06` (`Write Single Register`) — triggers Suricata visibility `sid:9001003` (`byte_test:1,=,6,7`).
- `Reference Number`: `0x9C41` (`40001`)
- `Data`: `0x04E2` (`1250`)

### 2. Response (`10.20.40.10:502` -> `10.20.40.30:52110`)
`07 D1  00 00  00 06  01  06  9C 41  04 E2`

- In Modbus `FC 06` (and `FC 05`), a successful PLC response **echoes the exact request** (`Transaction ID: 2001`, `FC: 06`, `Register: 40001`, `Value: 1250`).
- **Why SOC Analysts Check the Response:** Seeing the echoed `FC 06` (or `FC 05`) response with matching `Transaction Identifier` proves the PLC received and accepted the command at the protocol layer—though physical process state still requires operational verification.
