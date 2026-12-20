"""Unit tests for Milestone 1 fixture schema, uniqueness, and label isolation."""

from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest

VALIDATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = VALIDATION_DIR.parent
if str(VALIDATION_DIR) not in sys.path:
    sys.path.insert(0, str(VALIDATION_DIR))

from load_and_validate import (  # noqa: E402
    load_fixtures,
    strip_labels_for_detection,
    validate_dataset,
)


class TestSyntheticFixtures(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture_path = REPO_ROOT / "fixtures" / "synthetic_modbus_events.json"
        self.dataset = load_fixtures(self.fixture_path)

    def test_valid_dataset_passes(self) -> None:
        errors = validate_dataset(self.dataset)
        self.assertEqual(errors, [])

    def test_unique_event_ids_enforced(self) -> None:
        broken = copy.deepcopy(self.dataset)
        broken["events"][1]["event_id"] = broken["events"][0]["event_id"]
        errors = validate_dataset(broken)
        self.assertTrue(any("Duplicate event_id" in e for e in errors))

    def test_label_leakage_in_telemetry_rejected(self) -> None:
        broken = copy.deepcopy(self.dataset)
        broken["events"][0]["telemetry"]["expected_alert"] = False
        errors = validate_dataset(broken)
        self.assertTrue(any("Label leakage" in e for e in errors))

    def test_strip_labels_excludes_fixture_metadata(self) -> None:
        stripped = strip_labels_for_detection(self.dataset["events"][0])
        self.assertNotIn("fixture_metadata", stripped)
        self.assertEqual(stripped["telemetry_origin"], "synthetic")

    def test_dangling_related_event_id_rejected(self) -> None:
        broken = copy.deepcopy(self.dataset)
        broken["events"][0]["telemetry"]["related_event_ids"] = ["syn-evt-9999"]
        errors = validate_dataset(broken)
        self.assertTrue(any("unknown event_id" in e for e in errors))

    def test_non_synthetic_origin_rejected(self) -> None:
        broken = copy.deepcopy(self.dataset)
        broken["events"][0]["telemetry_origin"] = "zeek"
        errors = validate_dataset(broken)
        self.assertTrue(any("telemetry_origin" in e for e in errors))

    def test_configs_and_schema_are_valid_json(self) -> None:
        for rel in ("config/assets.json", "config/policy.json", "fixtures/schema.json"):
            loaded = load_fixtures(REPO_ROOT / rel)
            self.assertIsInstance(loaded, dict)


if __name__ == "__main__":
    unittest.main()
