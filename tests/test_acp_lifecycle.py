import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tracker.acp_lifecycle import (
    canonical_family_for_id,
    classify_identifier,
    compute_lead_time_days,
    compute_lifecycle_metrics,
    signal_priority_for_class,
)
from tracker.scanners import AntigravityAcpScanner

DATASET_PATH = Path(__file__).resolve().parent.parent / "data" / "acp_lifecycle_dataset.json"


class TestAcpLifecycleClassificationAndDataset(unittest.TestCase):
    def test_distinguishes_models_teamfood_slots_quota_fixtures_and_protos(self):
        self.assertEqual(classify_identifier("gemini-4-carbon", "MODEL_PLACEHOLDER_M427"), "production_model")
        self.assertEqual(classify_identifier("gemini-4-carbon-teamfood", "MODEL_PLACEHOLDER_M428"), "named_teamfood_variant")
        self.assertEqual(classify_identifier("carbon-g-medium-tf", "MODEL_PLACEHOLDER_M435"), "named_teamfood_variant")
        self.assertEqual(classify_identifier("gemini-4-argon-max-mode-tf", "MODEL_PLACEHOLDER_M436"), "named_teamfood_variant")
        self.assertEqual(classify_identifier("barium-b-tool-leakage-fix-tf", "MODEL_PLACEHOLDER_M373"), "internal_tf_slot")
        self.assertEqual(classify_identifier("le-01-tf", "MODEL_PLACEHOLDER_M414"), "internal_tf_slot")
        self.assertEqual(classify_identifier("agy-demo-high", "MODEL_PLACEHOLDER_M410"), "benchmark_or_demo")
        self.assertEqual(classify_identifier("gemini-3.8-flash-router", "MODEL_PLACEHOLDER_M422"), "router_or_alias")
        self.assertEqual(classify_identifier("gemini-google-teamfood-wtu"), "quota_fixture")
        self.assertEqual(classify_identifier("BACKEND_TYPE_TEAMFOOD"), "unrelated_proto")
        self.assertEqual(classify_identifier("GOOGLER_DOGFOOD_TIER"), "unrelated_proto")
        self.assertEqual(classify_identifier("/browser-vision"), "legacy_command")
        self.assertEqual(
            classify_identifier("[Teamfood] Invoke a browser with computer-use tools only with experimental model."),
            "legacy_command",
        )

    def test_signal_priority_tiers(self):
        self.assertEqual(signal_priority_for_class("production_model"), "high")
        self.assertEqual(signal_priority_for_class("named_teamfood_variant"), "high")
        self.assertEqual(signal_priority_for_class("internal_tf_slot"), "low")
        self.assertEqual(signal_priority_for_class("quota_fixture"), "exclude")
        self.assertEqual(signal_priority_for_class("unrelated_proto"), "exclude")
        self.assertEqual(signal_priority_for_class("legacy_command"), "exclude")

    def test_lead_time_and_metrics_math(self):
        self.assertAlmostEqual(
            compute_lead_time_days("2026-10-23T15:42:10+00:00", "2026-11-10"),
            17.35,
            places=2,
        )
        self.assertEqual(canonical_family_for_id("carbon-g-medium-tf"), "gemini-4-carbon")
        self.assertEqual(canonical_family_for_id("argon-sum"), "gemini-4-argon")

        sample = [
            {"variant_class": "named_teamfood_variant", "became_public_model": True, "lead_time_days": 17.35, "present_in_earliest_baseline": False},
            {"variant_class": "production_model", "became_public_model": True, "lead_time_days": -2.0, "present_in_earliest_baseline": False},
            {"variant_class": "internal_tf_slot", "became_public_model": False, "lead_time_days": None, "present_in_earliest_baseline": False},
        ]
        m = compute_lifecycle_metrics(sample)
        self.assertAlmostEqual(m["all_identifiers"]["public_model_precision"], 2 / 3, places=4)
        self.assertAlmostEqual(m["all_identifiers"]["non_public_false_positive_rate"], 1 / 3, places=4)
        self.assertEqual(m["all_identifiers"]["median_pre_release_lead_days"], 17.35)

    def test_historical_dataset_integrity_and_reproduced_hashes(self):
        self.assertTrue(DATASET_PATH.exists(), "data/acp_lifecycle_dataset.json must exist")
        ds = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
        archives = {a["version"]: a for a in ds["archives"]}
        for ver in ("1.2.0", "1.2.1", "1.3.0", "1.4.0", "1.4.2", "1.4.3"):
            self.assertTrue(archives[ver]["independently_extracted"])
            self.assertEqual(len(archives[ver]["doc_sha256"]), 64)
        # Verify Gemini 4 Carbon reproduced lead time (~17.35 days from v1.4.2 Oct 23 -> Nov 10)
        fams = {f["family"]: f for f in ds["frontier_family_lead_times"]}
        self.assertEqual(fams["gemini-4-carbon"]["earliest_build"], "1.4.2")
        self.assertAlmostEqual(fams["gemini-4-carbon"]["lead_time_to_ga_days"], 17.35, places=2)
        self.assertEqual(fams["gemini-4-argon"]["earliest_build"], "1.2.0")
        self.assertGreater(fams["gemini-4-argon"]["lead_time_to_ga_days"], 25.0)
        # Verify generic internal_tf_slot has 0% public precision in newly introduced post-v1.2.0 identifiers
        cls_metrics = ds["metrics"]["newly_introduced_by_variant_class"]
        self.assertEqual(cls_metrics["internal_tf_slot"]["public_model_precision"], 0.0)
        self.assertEqual(cls_metrics["named_teamfood_variant"]["public_model_precision"], 1.0)

    def test_acp_scanner_suppresses_low_only_tf_slots_and_excludes_quota_fixtures(self):
        fake_baselines = {
            "acp_releases": {
                "1.4.0": {
                    "version": "1.4.0",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.4.0-darwin-arm64.zip",
                    "zip_size": 100,
                    "etag": "a",
                    "doc_size": 1000,
                    "active_count": 1,
                    "models": ["gemini-4-argon-high"],
                    "enum_map": {"gemini-4-argon-high": "MODEL_PLACEHOLDER_M417"},
                    "detected_at": "2026-10-12T17:52:29+00:00",
                },
                "1.4.1": {
                    "version": "1.4.1",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.4.1-darwin-arm64.zip",
                    "zip_size": 101,
                    "etag": "b",
                    "doc_size": 1050,
                    "active_count": 3,
                    "models": [
                        "gemini-4-argon-high",
                        "barium-b-tool-leakage-fix-tf",
                        "gemini-google-teamfood-wtu",
                        "BACKEND_TYPE_TEAMFOOD",
                    ],
                    "enum_map": {"barium-b-tool-leakage-fix-tf": "MODEL_PLACEHOLDER_M373"},
                    "detected_at": "2026-10-16T16:21:54+00:00",
                },
                "1.4.2": {
                    "version": "1.4.2",
                    "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.4.2-darwin-arm64.zip",
                    "zip_size": 102,
                    "etag": "c",
                    "doc_size": 1100,
                    "active_count": 4,
                    "models": [
                        "gemini-4-argon-high",
                        "barium-b-tool-leakage-fix-tf",
                        "gemini-4-carbon-teamfood",
                    ],
                    "enum_map": {"gemini-4-carbon-teamfood": "MODEL_PLACEHOLDER_M428"},
                    "detected_at": "2026-10-23T15:42:10+00:00",
                },
            }
        }
        scanner = AntigravityAcpScanner()
        with (
            patch("tracker.scanners._load_baselines", return_value=fake_baselines),
            patch("tracker.scanners._save_baselines"),
            patch.object(scanner, "_fetch_registry_versions", return_value={}),
            patch.object(scanner, "_head_release", return_value=None),
        ):
            cards = scanner.scan()

        by_id = {c["id"]: c for c in cards}
        c_low = by_id["ag-acp-1.4.0-1.4.1-diff"]
        self.assertEqual(c_low["signal_tier"], "low")
        self.assertTrue(c_low["skip_discord"])
        # Non-model quota fixture & unrelated proto must be excluded from models list
        self.assertEqual([m["id"] for m in c_low["models"]], ["barium-b-tool-leakage-fix-tf"])

        c_high = by_id["ag-acp-1.4.1-1.4.2-diff"]
        self.assertEqual(c_high["signal_tier"], "high")
        self.assertFalse(c_high["skip_discord"])
        self.assertEqual(c_high["models"][0]["variant_class"], "named_teamfood_variant")


if __name__ == "__main__":
    unittest.main()
