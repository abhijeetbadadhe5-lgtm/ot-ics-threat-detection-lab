"""Unit and validation tests for Milestone 3 detections, boundaries, and deduplication."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"
if str(DETECTIONS_DIR) not in sys.path:
    sys.path.insert(0, str(DETECTIONS_DIR))

import engine  # noqa: E402
import run_detections  # noqa: E402


def _make_write_event(event_id: str, ts: str, src_ip: str = "10.20.40.30", origin: str = "synthetic") -> dict:
    return {
        "event_id": event_id,
        "telemetry_origin": origin,
        "timestamp": ts,
        "telemetry": {
            "event_type": "modbus",
            "src_ip": src_ip,
            "src_port": 52000,
            "dst_ip": "10.20.40.10",
            "dst_port": 502,
            "protocol": "modbus_tcp",
            "conn_state": "SF",
            "related_event_ids": [],
            "correlation_ref": f"ref-{event_id}",
            "modbus": {
                "unit_id": 1,
                "transaction_id": 9001,
                "function_code": 6,
                "function_name": "Write Single Register",
                "direction": "request",
                "register_address": 40001,
                "value": 1200,
            },
        },
        "fixture_metadata": {
            "scenario": "boundary_test",
            "expected_alert": False,
            "expected_rule": None,
            "expected_disposition": "benign",
            "notes": "Boundary test event",
        },
    }


def _make_conn_event(event_id: str, ts: str, src_ip: str, dst_ip: str, dst_port: int) -> dict:
    return {
        "event_id": event_id,
        "telemetry_origin": "synthetic",
        "timestamp": ts,
        "telemetry": {
            "event_type": "network_conn",
            "src_ip": src_ip,
            "src_port": 61000,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": "tcp",
            "conn_state": "REJ",
            "related_event_ids": [],
            "correlation_ref": "ref-test-disc",
        },
    }


class TestDetections(unittest.TestCase):
    def setUp(self) -> None:
        self.asset_index = engine.load_asset_index(REPO_ROOT / "config" / "assets.json")
        self.policy = engine.load_policy(REPO_ROOT / "config" / "policy.json")
        with (REPO_ROOT / "fixtures" / "synthetic_modbus_events.json").open("r", encoding="utf-8") as handle:
            self.fixtures = json.load(handle)["events"]

    def test_milestone1_fixtures_expected_alerts_and_quiet_cases(self) -> None:
        alerts = engine.run_detections(self.fixtures, self.policy, self.asset_index)
        self.assertEqual(len(alerts), 3)

        by_ref = {a["correlation_ref"]: a for a in alerts}
        self.assertIn("ref-unauth-src-write-001", by_ref)
        self.assertIn("ref-out-of-window-write-001", by_ref)
        self.assertIn("ref-disc-sweep-001", by_ref)

        # Quiet scenarios produced zero alerts
        self.assertNotIn("ref-hmi-poll-001", by_ref)
        self.assertNotIn("ref-maint-write-001", by_ref)
        self.assertNotIn("ref-inv-census-001", by_ref)

        # Unauthorized write assertions
        unauth_src = by_ref["ref-unauth-src-write-001"]
        self.assertEqual(unauth_src["rule_id"], "modbus_unauthorized_write")
        self.assertEqual(unauth_src["evidence_event_ids"], ["syn-evt-0005", "syn-evt-0006"])
        self.assertTrue(unauth_src["evidence_summary"]["controller_response_observed"])
        self.assertEqual(unauth_src["mitre_ics"][0]["technique_id"], "T1692.001")
        self.assertEqual(unauth_src["validation_basis"], "fixture_validation")

        # Out-of-window write assertions
        out_win = by_ref["ref-out-of-window-write-001"]
        self.assertEqual(out_win["rule_id"], "modbus_unauthorized_write")
        self.assertEqual(out_win["evidence_event_ids"], ["syn-evt-0007", "syn-evt-0008"])
        self.assertEqual(out_win["mitre_ics"][0]["technique_id"], "T1692.001")

        # Discovery sweep assertions (supports both T0846 and T0846.001)
        disc = by_ref["ref-disc-sweep-001"]
        self.assertEqual(disc["rule_id"], "unexpected_ot_discovery")
        self.assertEqual(len(disc["evidence_event_ids"]), 6)
        mitre_ids = {m["technique_id"] for m in disc["mitre_ics"]}
        self.assertEqual(mitre_ids, {"T0846", "T0846.001"})

    def test_maintenance_window_boundaries(self) -> None:
        cases = [
            ("2026-10-14T01:59:59Z", 1),  # 1s before open -> alert
            ("2026-10-14T02:00:00Z", 0),  # exact open inclusive -> quiet
            ("2026-10-14T03:59:59Z", 0),  # 1s before close -> quiet
            ("2026-10-14T04:00:00Z", 1),  # exact close exclusive -> alert
        ]
        for idx, (ts, expected_count) in enumerate(cases):
            ev = _make_write_event(f"bnd-{idx}", ts)
            alerts = engine.run_detections([ev], self.policy, self.asset_index)
            self.assertEqual(len(alerts), expected_count, f"Failed boundary at {ts}")

    def test_repeated_imports_do_not_duplicate_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "alerts.json"
            fixture_path = REPO_ROOT / "fixtures" / "synthetic_modbus_events.json"

            rc1 = run_detections.main(["--input", str(fixture_path), "--output", str(out_path)])
            rc2 = run_detections.main(["--input", str(fixture_path), "--output", str(out_path)])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            stored = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(stored["alert_count"], 3)
            self.assertEqual(len(stored["alerts"]), 3)
            alert_ids = [a["alert_id"] for a in stored["alerts"]]
            self.assertEqual(len(alert_ids), len(set(alert_ids)))

    def test_mitre_t0846_vs_t0846_001_specificity(self) -> None:
        # Host-only sweep: 3 distinct IPs on port 502 -> T0846 only (NOT T0846.001)
        host_sweep = [
            _make_conn_event("hs-1", "2026-10-14T15:00:01Z", "10.20.40.180", "10.20.40.10", 502),
            _make_conn_event("hs-2", "2026-10-14T15:00:02Z", "10.20.40.180", "10.20.40.11", 502),
            _make_conn_event("hs-3", "2026-10-14T15:00:03Z", "10.20.40.180", "10.20.40.12", 502),
        ]
        alerts_hs = engine.run_detections(host_sweep, self.policy, self.asset_index)
        self.assertEqual(len(alerts_hs), 1)
        self.assertEqual([m["technique_id"] for m in alerts_hs[0]["mitre_ics"]], ["T0846"])

        # Port scan on single PLC: 1 IP, 3 distinct ports -> T0846.001 only
        port_scan = [
            _make_conn_event("ps-1", "2026-10-14T15:05:01Z", "10.20.40.181", "10.20.40.10", 502),
            _make_conn_event("ps-2", "2026-10-14T15:05:02Z", "10.20.40.181", "10.20.40.10", 102),
            _make_conn_event("ps-3", "2026-10-14T15:05:03Z", "10.20.40.181", "10.20.40.10", 44818),
        ]
        alerts_ps = engine.run_detections(port_scan, self.policy, self.asset_index)
        self.assertEqual(len(alerts_ps), 1)
        self.assertEqual([m["technique_id"] for m in alerts_ps[0]["mitre_ics"]], ["T0846.001"])

    def test_pcap_validation_basis_for_zeek_origin(self) -> None:
        zeek_write = _make_write_event("zk-1", "2026-10-14T14:00:00Z", src_ip="10.20.40.99", origin="zeek")
        alerts = engine.run_detections([zeek_write], self.policy, self.asset_index)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["validation_basis"], "pcap_validation")
        self.assertEqual(alerts[0]["mitre_ics"][0]["validation_basis"], "pcap_validation")

    def test_detector_ignores_fixture_metadata_labels(self) -> None:
        mutated = copy.deepcopy(self.fixtures)
        for ev in mutated:
            ev["fixture_metadata"]["expected_alert"] = False
            ev["fixture_metadata"]["expected_disposition"] = "benign"
        alerts_orig = engine.run_detections(self.fixtures, self.policy, self.asset_index)
        alerts_mut = engine.run_detections(mutated, self.policy, self.asset_index)
        self.assertEqual(alerts_orig, alerts_mut)

    def test_approved_inventory_host_deviation_alerts(self) -> None:
        dev = _make_conn_event("inv-dev-1", "2026-10-14T01:05:00Z", "10.20.40.40", "10.20.40.10", 22)
        alerts = engine.run_detections([dev], self.policy, self.asset_index)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "unexpected_ot_discovery")


if __name__ == "__main__":
    unittest.main()
