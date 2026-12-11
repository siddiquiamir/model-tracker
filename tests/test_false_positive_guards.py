"""Regression tests for Discord false-positive guards (PR scrubs, Docker tags, HF org mirrors)."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from tracker import engine, scanners


class TestDocumentAnchors(unittest.TestCase):
    def test_section_names_are_not_model_ids_but_model_paths_and_examples_still_count(self):
        slug = "gemini-4-caching-pricing-changes"
        doc = (f"[Upcoming pricing changes](/docs/caching#{slug})\n"
               f'<h3 id="{slug}">Pricing details</h3>\n'
               f'## Pricing changes {{% id="{slug}" %}}\n'
               '[Model](/docs/models/gemini-4-example#limits) and `gemini-4-preview`.')
        self.assertEqual(scanners._document_model_ids(doc), {"gemini-4-example", "gemini-4-preview"})
        self.assertTrue(engine._is_retired_card({"scanner": "docs-radar", "models": [{"id": slug}]}))


class TestDockerHubFalsePositiveGuards(unittest.TestCase):
    def test_blocks_dev_and_gpu_tags_for_known_models_while_keeping_unreleased(self) -> None:
        known_canon = {
            scanners._canonical_model_slug("glm-5.3"),
            scanners._canonical_model_slug("glm-5.3-flash"),
            scanners._canonical_model_slug("deepseek-v4.1-flash"),
        }
        check = scanners.HighAlphaLeakChannelsScanner._is_novel_docker_model_tag

        # False positives observed Dec 10, 2026
        self.assertFalse(check("glm53-fp8kv-rubin-c569263", known_canon))
        self.assertFalse(check("dev-cu13-glm53-flash-agentx", known_canon))
        self.assertFalse(check("dev-glm53-flash-agentx", known_canon))
        self.assertFalse(check("nightly-dsv41-flash-mi355x-fp4", known_canon))
        self.assertFalse(check("dev-cu128-qwen-nightly", known_canon))

        # Genuine day-0 unreleased model tags must still fire
        self.assertTrue(check("v0.5.9-cu128-glm6-preview", known_canon))
        self.assertTrue(check("nightly-deepseek-v5-fp8", known_canon))
        self.assertTrue(check("vllm-qwen4-max-b200", known_canon))


class TestHuggingFaceMirrorGuard(unittest.TestCase):
    def test_suppresses_official_org_mirror_of_older_personal_repo(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        older_matches = [
            {"id": "Ruicheng/moge-3-vitg", "createdAt": "2026-08-18T07:43:02.000Z"},
            {"id": "microsoft/moge-3-vitg", "createdAt": "2026-12-11T02:53:07.000Z"},
        ]
        with patch.object(scanners, "_http_get_json", return_value=older_matches):
            self.assertTrue(
                scanner._is_existing_hf_mirror("microsoft/moge-3-vitg", "2026-12-11T02:53:07.000Z")
            )

    def test_distinguishes_new_from_inconclusive_mirror_lookup(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        only_self = [{"id": "deepseek-ai/DeepSeek-V5", "createdAt": "2026-12-11T03:00:00.000Z"}]
        with patch.object(scanners, "_http_get_json", return_value=only_self):
            self.assertIs(scanner._is_existing_hf_mirror(only_self[0]["id"], only_self[0]["createdAt"]), False)
        with patch.object(scanners, "_http_get_json", side_effect=RuntimeError("timeout")):
            self.assertIsNone(
                scanner._is_existing_hf_mirror("deepseek-ai/DeepSeek-V5", "2026-12-11T03:00:00.000Z")
            )
        for rows in ({}, [], [{"id": "person/DeepSeek-V5"}, *only_self]):
            with self.subTest(rows=rows), patch.object(scanners, "_http_get_json", return_value=rows):
                self.assertIsNone(scanner._is_existing_hf_mirror(only_self[0]["id"], only_self[0]["createdAt"]))

    def test_retry_after_lookup_failure_preserves_backfill_and_prior_absence(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        rid = "example/Model-V5"
        created = datetime.now(timezone.utc).isoformat()
        for bootstrap in (False, True):
            baseline = {"hf_last_checked_at": "2026-01-01T00:00:00Z"}
            if not bootstrap:
                baseline["hf_seen_repos_v2"] = {"example": []}
            listings = [{rid: {"id": rid, "createdAt": created}}, {}, {}]
            with self.subTest(bootstrap=bootstrap), \
                 patch.object(scanner, "WATCHED_ORGS", [("example", "Example", "example", "#fff")]), \
                 patch.object(scanner, "_list_org_repos", side_effect=listings), \
                 patch.object(scanner, "_is_existing_hf_mirror", side_effect=[None, False]), \
                 patch.object(scanners, "_load_baselines", return_value=baseline), \
                 patch.object(scanners, "_save_baselines"):
                self.assertEqual(scanner.scan(), [])
                self.assertNotIn(rid, baseline["hf_seen_repos_v2"]["example"])
                card, = scanner.scan()
                self.assertEqual(bool(card.get("backfill")), bootstrap)
                if not bootstrap:
                    self.assertEqual(card["prior_absent_at"], "2026-01-01T00:00:00Z")
                self.assertEqual(scanner.scan(), [])


class TestRetiredNoisyCards(unittest.TestCase):
    def test_only_verified_document_links_survive_provider_scanner_migration(self) -> None:
        old = {"id": "openapi-spec-legacy", "scanner": "provider-openapi"}
        self.assertTrue(engine._is_retired_card(old))
        self.assertFalse(engine._is_retired_card({**old, "provider_evidence_kind": "official_model_document_link"}))

    def test_retracted_claim_cannot_resurface_under_another_source(self) -> None:
        for alias in ("gemini-cw-1", "google/Gemini-CW-200", "models/gemini-cw-1"):
            with self.subTest(alias=alias):
                self.assertTrue(engine._is_retired_card({
                    "id": "different-id", "scanner": "gateway-radar",
                    "models": [{"id": "other-model"}, {"id": alias}],
                }))
        self.assertFalse(engine._is_retired_card({
            "id": "near-match", "scanner": "gateway-radar", "models": [{"id": "gemini-cw-100"}],
        }))

    def test_retires_overnight_false_positive_cards_only(self) -> None:
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-a06189a64b", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-dc76bf8da8", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-ebf4ca0916", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-7869944197", "scanner": "github-pr-scrub"}))
        self.assertTrue(
            engine._is_retired_card(
                {
                    "id": "gh-scrub-999999",
                    "scanner": "github-pr-scrub",
                    "models": [{"id": "gemini-cw-1"}, {"id": "gemini-cw-200"}],
                }
            )
        )
        self.assertTrue(
            engine._is_retired_card(
                {"id": "gh-scrub-123456", "scanner": "github-pr-scrub", "models": [{"id": "gemini-code"}]}
            )
        )
        self.assertTrue(
            engine._is_retired_card(
                {"id": "gh-scrub-654321", "scanner": "github-pr-scrub", "models": [{"id": "gemini-vertex"}]}
            )
        )
        self.assertTrue(engine._is_retired_card({"id": "hf-microsoft_moge-3-vitg", "scanner": "huggingface"}))
        self.assertTrue(engine._is_retired_card({"id": "hf-microsoft_moge-3-vitl", "scanner": "huggingface"}))
        self.assertTrue(
            engine._is_retired_card(
                {
                    "id": "docker-hub-lmsysorg_sglang-abc123",
                    "scanner": "docker-hub",
                    "models": [{"id": "glm53-fp8kv-rubin-c569263"}],
                }
            )
        )
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-ab6d29aa07", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-any-future-id", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-code-leak-12345678", "scanner": "github-code-leak"}))
        # Genuine card remains untouched
        self.assertFalse(
            engine._is_retired_card(
                {
                    "id": "live-api-gemini-dcdcbcf4",
                    "scanner": "live-api-diff",
                    "models": [{"id": "gemini-transcribe-1"}],
                }
            )
        )

    def test_github_pr_scrub_not_scheduled_in_scan(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        scheduled_names = []

        def _fake_run(baselines, tasks, max_workers=8, log_prefix=""):
            scheduled_names.extend(name for name, _ in tasks)
            return [], False

        with patch.object(scanners, "_load_baselines", return_value={}), patch.object(
            scanner, "_run_parallel_subscanners", side_effect=_fake_run
        ):
            scanner.scan()

        self.assertNotIn("github-pr-scrub", scheduled_names)
        self.assertNotIn("github-code-leaks", scheduled_names)


if __name__ == "__main__":
    unittest.main()
