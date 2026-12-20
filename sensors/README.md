# Native & Normalized Sensor Pipeline (Milestone 2)

## Directory Contract

- `sensors/native/zeek/` — Raw Zeek `conn.log` and `modbus.log` generated from offline PCAP replay.
- `sensors/native/suricata/` — Raw Suricata `eve.json` generated from offline PCAP replay.
- `sensors/normalized/` — Normalized events produced by `normalize_sensors.py` (`telemetry_origin` set to `"zeek"` or `"suricata"`).
- `sensors/suricata/` — Pinned Suricata `7.0.8` offline config (`suricata-offline.yaml`) and visibility rules (`rules/ot-modbus-visibility.rules`).
- `sensors/run_offline_sensors.ps1` — PowerShell wrapper to run pinned Zeek (`zeek/zeek:7.0.5`) and Suricata (`jasonish/suricata:7.0.8`) containers against a PCAP.

> **Important:** Native sensor directories are never populated with synthetic fixture data. If no PCAP/sensor runtime is available on the host, `normalize_sensors.py` reports the missing native logs and leaves `sensors/native/` clean.
