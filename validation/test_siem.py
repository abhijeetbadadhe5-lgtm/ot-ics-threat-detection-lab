"""Offline validation tests for Milestone 4 SIEM ingest and Kibana saved objects."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SIEM_DIR = REPO_ROOT / "siem"
if str(SIEM_DIR) not in sys.path:
    sys.path.insert(0, str(SIEM_DIR))

import ingest_to_es  # noqa: E402


class TestSiemPipeline(unittest.TestCase):
    def test_kibana_saved_objects_ndjson_valid_and_complete(self) -> None:
        ndjson_path = SIEM_DIR / "kibana" / "ot_soc_triage_dashboard.ndjson"
        lines = [line for line in ndjson_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        objs = [json.loads(line) for line in lines]

        by_id = {obj["id"]: obj for obj in objs}
        self.assertIn("dv-ot-alerts", by_id)
        self.assertIn("dv-ot-telemetry", by_id)
        self.assertIn("viz-ot-alert-timeline", by_id)
        self.assertIn("search-ot-alerts-table", by_id)
        self.assertIn("search-ot-telemetry-evidence", by_id)
        self.assertIn("ot-soc-triage-dashboard", by_id)

        # Verify required triage table columns are present
        alert_cols = set(by_id["search-ot-alerts-table"]["attributes"]["columns"])
        required_cols = {
            "timestamp",
            "rule_name",
            "source_ip",
            "affected_plc_ip",
            "evidence_event_ids",
            "reason",
            "telemetry_origin",
        }
        self.assertTrue(required_cols.issubset(alert_cols))

        # Verify all dashboard panel references resolve inside the NDJSON
        for ref in by_id["ot-soc-triage-dashboard"]["references"]:
            self.assertIn(ref["id"], by_id)

    def test_dry_run_ingest_idempotent_ids_and_evidence_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_ndjson = Path(tmp) / "bulk_ingest.ndjson"
            rc = ingest_to_es.main(["--dry-run", "--dry-run-out", str(out_ndjson)])
            self.assertEqual(rc, 0)

            raw_lines = [line for line in out_ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(raw_lines) % 2, 0)

            telemetry_docs: dict[str, dict] = {}
            alert_docs: dict[str, dict] = {}
            for i in range(0, len(raw_lines), 2):
                action = json.loads(raw_lines[i])["index"]
                doc = json.loads(raw_lines[i + 1])
                if action["_index"] == "ot-telemetry":
                    self.assertEqual(action["_id"], doc["event_id"])
                    self.assertNotIn("fixture_metadata", doc)
                    telemetry_docs[doc["event_id"]] = doc
                elif action["_index"] == "ot-alerts":
                    self.assertEqual(action["_id"], doc["alert_id"])
                    alert_docs[doc["alert_id"]] = doc

            self.assertGreaterEqual(len(telemetry_docs), 17)
            for idx in range(1, 18):
                self.assertIn(f"syn-evt-{idx:04d}", telemetry_docs)
            self.assertEqual(len(alert_docs), 3)

            # Verify evidence link from Kibana alert to supporting telemetry
            target_alert = alert_docs["alrt-write-2328db3e4988"]
            self.assertEqual(target_alert["evidence_event_ids"], ["syn-evt-0005", "syn-evt-0006"])
            for ev_id in target_alert["evidence_event_ids"]:
                self.assertIn(ev_id, telemetry_docs)
                self.assertEqual(
                    telemetry_docs[ev_id]["telemetry"]["correlation_ref"],
                    target_alert["correlation_ref"],
                )


if __name__ == "__main__":
    unittest.main()
