# Isolated OpenPLC Conveyor Baseline (Milestone 5)

This directory contains an optional, isolated OpenPLC v3 conveyor simulation (`CELL-BIW-02`) and a benign stdlib Modbus/TCP client. **The offline fixture demo in Milestones 1–4 works completely without OpenPLC or Docker.**

## Conveyor Tag Map (`openplc/tag_map.json`)

| Tag | OpenPLC Address | Modbus Type & Address | Purpose |
| :--- | :--- | :--- | :--- |
| `conveyor_run_cmd` | `%QX0.0` | Coil `0` (`00001`) | Motor run command |
| `conveyor_interlock_stop` | `%QX0.1` | Coil `1` (`00002`) | Interlock stop flag |
| `motor_running_fb` | `%IX0.0` | Discrete Input `0` (`10001`) | Motor running feedback |
| `speed_setpoint_rpm` | `%QW0` | Holding Register `0` (`40001`) | Conveyor speed setpoint (`0–2000` RPM) |
| `part_counter` | `%IW0` | Input Register `0` (`30001`) | Shift subframe count |
| `fault_code` | `%IW1` | Input Register `1` (`30002`) | Cell fault code (`0` = Healthy) |

## Reproducing Benign Baseline Traffic (Requires Docker + Capture Tool)

1. Build and start OpenPLC isolated on localhost (`127.0.0.1:1502` -> container `502`):

```powershell
docker compose -f .\openplc\docker-compose.yml up -d --build
```

2. Upload `openplc/conveyor_cell.st` in the OpenPLC web UI (`http://127.0.0.1:8080`, default login `openplc`/`openplc`) and start the PLC runtime.
3. Capture traffic on the OpenPLC container interface (`tcp port 502`) to `sensors/native/benign_openplc.pcap` (e.g., via `zeek -C -i eth0 -f "tcp port 502" -w /out/benign_openplc.pcap` in a `--net=container:ot-lab-openplc` sidecar).
4. Run expected HMI polling (`FC 01`, `FC 03`, `FC 04`) and an approved maintenance setpoint change (`FC 06` on register `0` -> `1300` RPM):

```powershell
python .\openplc\benign_modbus_client.py --host 127.0.0.1 --port 1502 --poll-cycles 3 --approved-setpoint 1300
```

5. Validate the capture through Zeek (`7.0.5`), Suricata (`7.0.8`), the normalizer, and the detection engine:

```powershell
powershell -ExecutionPolicy Bypass -File .\sensors\run_offline_sensors.ps1 -PcapPath .\sensors\native\benign_openplc.pcap
python .\sensors\normalize_sensors.py --require-native
python .\detections\run_detections.py --input .\sensors\normalized\sensor_events.json --output .\detections\output\openplc_baseline_alerts.json --reset-output
```

Expected sensor outcome:
- Suricata `ot-modbus-visibility.rules` logs protocol visibility (`sid:9001001`, `sid:9001003` for the `FC 06` change).
- Zeek `modbus.log` records `READ_COILS`, `READ_HOLDING_REGISTERS`, `READ_INPUT_REGISTERS`, and `WRITE_SINGLE_REGISTER`.
- Detection engine produces **0 policy alerts** (`Alerts Generated: 0`), confirming quiet benign baseline behavior.

## Host Verification Status

Verified live against `ot-lab-openplc:v3` (built from `thiagoralves/OpenPLC_v3` commit `b5d41356dab4aeadca0dd7ca64ba542f870b595d`):
- `conveyor_cell.st` compiled inside OpenPLC v3 and served Modbus/TCP on `127.0.0.1:1502`.
- `benign_modbus_client.py` completed `10` acknowledged Modbus/TCP transactions (`3` poll cycles of `FC 01/03/04` + `1` `FC 06` write to `1300`), captured in `sensors/native/benign_openplc.pcap` (`3144` bytes).
- Zeek `7.0.5` and Suricata `7.0.8` replayed the PCAP cleanly into `50` normalized sensor events (`telemetry_origin` = `zeek`, `suricata`) with `0` policy alerts.
