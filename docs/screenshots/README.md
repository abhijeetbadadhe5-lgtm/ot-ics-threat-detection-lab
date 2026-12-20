# Dashboard & Runtime Screenshots

All screenshots below were captured directly from the running applications (`http://127.0.0.1:5601` for Kibana `8.15.3` and `http://127.0.0.1:8080` for OpenPLC v3):

- `kibana_triage_dashboard.png` — Full `OT/ICS SOC Triage — Modbus/TCP Monitoring` dashboard showing the alert timeline, telemetry origin breakdown, `OT SOC Alert Triage Table` (`3` alerts), and `Supporting OT Telemetry Evidence`.
- `kibana_evidence_filter.png` — Filtered Kibana view (`correlation_ref: "ref-unauth-src-write-001" or telemetry.correlation_ref: "ref-unauth-src-write-001"`) isolating alert `alrt-write-2328db3e4988` alongside its two supporting telemetry events: `syn-evt-0005` (`FC 05` request) and `syn-evt-0006` (echoed PLC response).
- `openplc_running.png` — Live OpenPLC v3 runtime executing `ConveyorCellControl` (`openplc/conveyor_cell.st`) with Modbus/TCP listening on port `502`.
