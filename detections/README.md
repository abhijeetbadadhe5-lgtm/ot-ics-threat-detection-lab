# Detections (Milestone 3)

- `detections/engine.py` — Detection rules (`modbus_unauthorized_write`, `unexpected_ot_discovery`), UTC maintenance window boundary logic, MITRE ATT&CK for ICS mapping (`T1692.001`, `T0846`, `T0846.001`), and deterministic alert deduplication (`merge_alerts`).
- `detections/run_detections.py` — CLI to evaluate normalized events or synthetic fixtures and persist deduplicated alerts to `detections/output/alerts.json`.
