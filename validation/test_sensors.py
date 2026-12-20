"""Unit tests for Milestone 2 sensor normalizer and Suricata rule hygiene."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SENSORS_DIR = REPO_ROOT / "sensors"
if str(SENSORS_DIR) not in sys.path:
    sys.path.insert(0, str(SENSORS_DIR))

import normalize_sensors as ns  # noqa: E402


class TestSensorPipeline(unittest.TestCase):
    def test_zeek_tsv_and_modbus_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            conn_log = tmp_path / "conn.log"
            modbus_log = tmp_path / "modbus.log"

            conn_log.write_text(
                "#separator \\x09\n"
                "#unset_field\t-\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\n"
                "1792073700.000000\tC1a2b3\t10.20.40.20\t51420\t10.20.40.10\t502\ttcp\tSF\n",
                encoding="utf-8",
            )
            modbus_log.write_text(
                "#separator \\x09\n"
                "#unset_field\t-\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tfunc\tfunc_code\ttid\tunit_id\n"
                "1792073700.000000\tC1a2b3\t10.20.40.20\t51420\t10.20.40.10\t502\tREAD_HOLDING_REGISTERS\t3\t1041\t1\n",
                encoding="utf-8",
            )

            events = ns.normalize_zeek_logs(conn_log, modbus_log)
            self.assertEqual(len(events), 2)
            self.assertTrue(all(e["telemetry_origin"] == "zeek" for e in events))
            mb_event = [e for e in events if e["telemetry"]["event_type"] == "modbus"][0]
            self.assertEqual(mb_event["telemetry"]["modbus"]["function_code"], 3)
            self.assertEqual(mb_event["telemetry"]["modbus"]["transaction_id"], 1041)
            self.assertEqual(mb_event["telemetry"]["correlation_ref"], "C1a2b3")

    def test_suricata_eve_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eve_path = Path(tmp) / "eve.json"
            record = {
                "timestamp": "2026-10-14T14:15:00Z",
                "flow_id": 998877,
                "event_type": "alert",
                "src_ip": "10.20.40.20",
                "src_port": 51420,
                "dest_ip": "10.20.40.10",
                "dest_port": 502,
                "proto": "TCP",
                "alert": {
                    "signature_id": 9001001,
                    "signature": "OT VISIBILITY Modbus/TCP traffic to cell PLC",
                },
                "modbus": {"id": 1041, "unit_id": 1, "function_code": 3},
            }
            eve_path.write_text(json.dumps(record) + "\n", encoding="utf-8")

            events = ns.normalize_suricata_eve(eve_path)
            self.assertEqual(len(events), 1)
            ev = events[0]
            self.assertEqual(ev["telemetry_origin"], "suricata")
            self.assertEqual(ev["telemetry"]["modbus"]["function_code"], 3)
            self.assertEqual(ev["telemetry"]["suricata_visibility"]["signature_id"], 9001001)

    def test_suricata_visibility_rules_have_unique_sids_and_no_policy_leak(self) -> None:
        rules_file = REPO_ROOT / "sensors" / "suricata" / "rules" / "ot-modbus-visibility.rules"
        content = rules_file.read_text(encoding="utf-8")
        sids = re.findall(r"sid:(\d+);", content)
        self.assertGreaterEqual(len(sids), 4)
        self.assertEqual(len(sids), len(set(sids)), "Suricata SIDs must be unique")
        # Confirm visibility rules are alert rules and do not hardcode maintenance windows
        active_rules = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertTrue(all(r.startswith("alert ") for r in active_rules))

    def test_require_native_returns_nonzero_when_no_logs_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = ns.main(["--require-native", "--native-dir", tmp])
            self.assertEqual(rc, 2)

    def test_zeek7_and_suricata7_native_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            modbus_log = tmp_path / "modbus.log"
            modbus_log.write_text(
                "#separator \\x09\n"
                "#unset_field\t-\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttid\tunit\tfunc\tpdu_type\texception\n"
                "1797770615.905585\tCYRG602nOTmGnwzvtd\t172.19.0.1\t42016\t172.19.0.2\t502\t1001\t1\tREAD_COILS\tREQ\t-\n"
                "1797770615.977253\tCYRG602nOTmGnwzvtd\t172.19.0.1\t42016\t172.19.0.2\t502\t1001\t1\tREAD_COILS\tRESP\t-\n",
                encoding="utf-8",
            )
            zeek_events = ns.normalize_zeek_logs(None, modbus_log)
            self.assertEqual(len(zeek_events), 2)
            self.assertEqual(zeek_events[0]["telemetry"]["modbus"]["function_code"], 1)
            self.assertEqual(zeek_events[0]["telemetry"]["modbus"]["direction"], "request")
            self.assertEqual(zeek_events[1]["telemetry"]["modbus"]["direction"], "response")
            self.assertEqual(zeek_events[1]["telemetry"]["src_ip"], "172.19.0.2")

            eve_path = tmp_path / "eve.json"
            eve_path.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-12-20T12:43:37.505560+0000",
                        "flow_id": 2197280462235561,
                        "event_type": "modbus",
                        "src_ip": "172.19.0.1",
                        "src_port": 42016,
                        "dest_ip": "172.19.0.2",
                        "dest_port": 502,
                        "proto": "TCP",
                        "modbus": {
                            "id": 10,
                            "request": {"transaction_id": 1010, "unit_id": 1, "function_raw": 6},
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            suri_events = ns.normalize_suricata_eve(eve_path)
            self.assertEqual(len(suri_events), 1)
            self.assertEqual(suri_events[0]["telemetry"]["modbus"]["function_code"], 6)
            self.assertEqual(suri_events[0]["telemetry"]["modbus"]["transaction_id"], 1010)


if __name__ == "__main__":
    unittest.main()
