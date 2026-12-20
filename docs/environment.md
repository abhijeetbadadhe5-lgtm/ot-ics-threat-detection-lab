# Tested Environment

This document records the exact host environment and container versions verified end-to-end.

| Component | Observed Value / Status | Notes |
| :--- | :--- | :--- |
| **Operating System** | Microsoft Windows NT 10.0.26300.0 (Windows 11) | Host OS |
| **Shell** | Windows PowerShell 5.1 | Use `-ExecutionPolicy Bypass` when invoking `.ps1` scripts on Restricted hosts |
| **Python** | Python `3.15.2` | Offline pipeline uses Python 3 standard library only (`playwright` used only for optional automation/screenshots) |
| **Git** | `git version 2.56.0.windows.3` | Available |
| **Docker** | `Docker version 29.10.2, build 57d3ebd` / `Docker Compose v5.8.1` | Installed via Docker Desktop (`C:\Users\ADMIN\AppData\Local\Programs\DockerDesktop\resources\bin`) |
| **Elasticsearch / Kibana** | `8.15.3` (`ot-lab-elasticsearch`, `ot-lab-kibana`) | Live single-node cluster on `127.0.0.1:9200` and `127.0.0.1:5601`; `70` items indexed (`3` alerts + `67` telemetry docs) |
| **Zeek** | `zeek/zeek:7.0.5` | Live offline PCAP replay (`conn.log`, `modbus.log`) and live container PCAP capture verified |
| **Suricata** | `jasonish/suricata:7.0.8` | `suricata -T` passed (`4` rules loaded, `0` failed); offline replay (`-k none`) produced `eve.json` alerts (`sid:9001001`, `sid:9001003`) & Modbus records |
| **OpenPLC** | `ot-lab-openplc:v3` (built from `thiagoralves/OpenPLC_v3` commit `b5d41356dab4aeadca0dd7ca64ba542f870b595d`) | `conveyor_cell.st` compiled and ran live on `127.0.0.1:8080` / `127.0.0.1:1502`; `10` benign Modbus/TCP transactions captured |
| **Wireshark / tshark** | Not installed locally | Packet walkthrough documented from Modbus/TCP specification and verified against Zeek/Suricata fields |
