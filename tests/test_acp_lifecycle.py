import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tracker.acp_lifecycle import (
    canonical_family_for_id,
    classify_identifier,
    compute_lead_time_days,
    compute_lifecycle_metrics,
    determine_outcome,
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

    def test_four_way_outcome_separates_unresolved_from_confirmed_false_positives(self):
        self.assertEqual(
            determine_outcome("gemini-4-carbon-teamfood", "named_teamfood_variant", "gemini-4-carbon"),
            "released",
        )
        self.assertEqual(
            determine_outcome("le-01-tf", "internal_tf_slot", None),
            "internal_only",
        )
        self.assertEqual(
            determine_outcome("agy-demo-high", "benchmark_or_demo", None),
            "internal_only",
        )
        # Named codename without established public mapping must be 'unresolved', NOT 'internal_only'
        self.assertEqual(
            determine_outcome("barium-b-tool-leakage-fix-tf", "internal_tf_slot", None),
            "unresolved",
        )
        self.assertEqual(
            determine_outcome("gemini-launch-candidate", "router_or_alias", None, was_removed_in_discovery=True),
            "removed_unreleased",
        )

    def test_signal_priority_tiers(self):
        self.assertEqual(signal_priority_for_class("production_model"), "high")
        self.assertEqual(signal_priority_for_class("named_teamfood_variant"), "high")
        self.assertEqual(signal_priority_for_class("internal_tf_slot"), "low")
        self.assertEqual(signal_priority_for_class("quota_fixture"), "exclude")
        self.assertEqual(signal_priority_for_class("unrelated_proto"), "exclude")
        self.assertEqual(signal_priority_for_class("legacy_command"), "exclude")

    def test_dual_level_precision_excludes_unresolved_from_confirmed_fp(self):
        self.assertAlmostEqual(
            compute_lead_time_days("2026-10-23T15:42:10+00:00", "2026-11-10"),
            17.35,
            places=2,
        )
        self.assertEqual(canonical_family_for_id("carbon-g-medium-tf"), "gemini-4-carbon")
        self.assertEqual(canonical_family_for_id("argon-sum"), "gemini-4-argon")

        sample = [
            {"id": "gemini-4-carbon", "canonical_family": "gemini-4-carbon", "variant_class": "production_model", "outcome": "released", "became_public_model": True, "lead_time_days": 17.35, "present_in_earliest_baseline": False},
            {"id": "gemini-4-carbon-teamfood", "canonical_family": "gemini-4-carbon", "variant_class": "named_teamfood_variant", "outcome": "released", "became_public_model": True, "lead_time_days": 17.35, "present_in_earliest_baseline": False},
            {"id": "agy-demo-high", "canonical_family": None, "variant_class": "benchmark_or_demo", "outcome": "internal_only", "became_public_model": False, "lead_time_days": None, "present_in_earliest_baseline": False},
            {"id": "barium-b-no-lie-si-tf", "canonical_family": None, "variant_class": "internal_tf_slot", "outcome": "unresolved", "became_public_model": False, "lead_time_days": None, "present_in_earliest_baseline": False},
        ]
        m = compute_lifecycle_metrics(sample)
        # Identifier-level: 2 released, 1 internal_only, 1 unresolved -> resolved_total=3, resolved_prec=2/3
        self.assertEqual(m["all_identifiers"]["outcomes"]["unresolved"], 1)
        self.assertAlmostEqual(m["all_identifiers"]["resolved_public_precision"], 2 / 3, places=4)
        self.assertAlmostEqual(m["all_identifiers"]["confirmed_false_positive_rate_on_resolved"], 1 / 3, places=4)
        # Independent family-level: 2 Carbon variants collapse to 1 family -> 1 released, 1 internal_only, 1 unresolved -> resolved_prec=0.5
        self.assertEqual(m["all_independent_families"]["independent_families"], 3)
        self.assertEqual(m["all_independent_families"]["outcomes"], {"released": 1, "internal_only": 1, "removed_unreleased": 0, "unresolved": 1})
        self.assertAlmostEqual(m["all_independent_families"]["resolved_family_precision"], 0.5, places=4)

    def test_historical_dataset_integrity_reproduced_hashes_and_v145_diff(self):
        self.assertTrue(DATASET_PATH.exists(), "data/acp_lifecycle_dataset.json must exist")
        ds = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
        archives = {a["version"]: a for a in ds["archives"]}
        for ver in ("1.2.0", "1.2.1", "1.3.0", "1.4.0", "1.4.2", "1.4.3"):
            self.assertTrue(archives[ver]["independently_extracted"])
            self.assertEqual(len(archives[ver]["doc_sha256"]), 64)
        # Full archive SHA-256 verified for v1.4.4 and v1.4.5
        self.assertEqual(len(archives["1.4.4"]["zip_sha256"]), 64)
        self.assertEqual(len(archives["1.4.5"]["zip_sha256"]), 64)
        self.assertEqual(ds["v1_4_4_vs_v1_4_5_archive_diff"]["removed_count"], 751)
        self.assertEqual(ds["v1_4_4_vs_v1_4_5_archive_diff"]["added_count"], 0)
        # Resolved v1.4.2 first appearance for Gemini 4 Carbon
        fams = {f["family"]: f for f in ds["frontier_family_lead_times"]}
        self.assertEqual(fams["gemini-4-carbon"]["earliest_build"], "1.4.2")
        self.assertAlmostEqual(fams["gemini-4-carbon"]["lead_time_to_ga_days"], 17.35, places=2)
        self.assertEqual(fams["gemini-4-argon"]["earliest_build"], "1.2.0")
        self.assertAlmostEqual(fams["gemini-4-argon"]["lead_time_to_ga_days"], 26.27, places=2)
        # Unresolved codenames must be tracked separately from confirmed internal_only
        cls_metrics = ds["metrics"]["newly_introduced_by_variant_class"]
        self.assertGreater(cls_metrics["internal_tf_slot"]["outcomes"]["unresolved"], 0)
        self.assertEqual(cls_metrics["named_teamfood_variant"]["resolved_public_precision"], 1.0)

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
        self.assertEqual([m["id"] for m in c_low["models"]], ["barium-b-tool-leakage-fix-tf"])

        c_high = by_id["ag-acp-1.4.1-1.4.2-diff"]
        self.assertEqual(c_high["signal_tier"], "high")
        self.assertFalse(c_high["skip_discord"])
        self.assertEqual(c_high["models"][0]["variant_class"], "named_teamfood_variant")


if __name__ == "__main__":
    unittest.main()
