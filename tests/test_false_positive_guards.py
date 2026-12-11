"""Regression tests for Discord false-positive guards (PR scrubs, Docker tags, HF org mirrors)."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from tracker import engine, scanners


class TestPrScrubFalsePositiveGuards(unittest.TestCase):
    def test_blocks_deployment_aliases_and_product_slugs_while_keeping_real_leaks(self) -> None:
        known_canon = {
            scanners._canonical_model_slug("gpt-5-mini"),
            scanners._canonical_model_slug("deepseek-v4.1-flash"),
            scanners._canonical_model_slug("gemini-4-carbon"),
        }
        revisions = [
            (
                "Tested on gpt-5-mini-fwd, gpt-5-mini-sources, deepseek-v41-flash-8, "
                "gemini-code, gemini-vertex, claude-bedrock, gpt-azure, claude-for-microsoft-365, "
                "gemini-cw-1, gemini-cw-200, gpt-qa-2, "
                "and leaked gpt-6.3-astra + claude-opus-5-6 + gemini-4-krypton + claude-nougat-eap.\n"
                "  - model_name: gemini-proxy-999\n"
                "    litellm_params:\n"
                "      model: gemini/gemini-3.8-flash\n"
            )
        ]
        scrubbed = scanners.HighAlphaLeakChannelsScanner._extract_scrubbed_model_ids(
            revisions=revisions,
            current_body="Recipe for DeepSeek-V4.1-Flash and gpt-5-mini.",
            title="Fix web search and MI355X recipe",
            known_canon=known_canon,
        )
        self.assertNotIn("gpt-5-mini-fwd", scrubbed)
        self.assertNotIn("gpt-5-mini-sources", scrubbed)
        self.assertNotIn("deepseek-v41-flash-8", scrubbed)
        self.assertNotIn("gemini-code", scrubbed)
        self.assertNotIn("gemini-vertex", scrubbed)
        self.assertNotIn("claude-bedrock", scrubbed)
        self.assertNotIn("gpt-azure", scrubbed)
        self.assertNotIn("claude-for-microsoft-365", scrubbed)
        self.assertNotIn("gemini-cw-1", scrubbed)
        self.assertNotIn("gemini-cw-200", scrubbed)
        self.assertNotIn("gpt-qa-2", scrubbed)
        self.assertNotIn("gemini-proxy-999", scrubbed)
        self.assertIn("gpt-6.3-astra", scrubbed)
        self.assertIn("claude-opus-5-6", scrubbed)
        self.assertIn("gemini-4-krypton", scrubbed)
        self.assertIn("claude-nougat-eap", scrubbed)

    def test_third_party_pr_scrub_sets_skip_discord_while_first_party_alerts(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        fake_graphql = {
            ("openai", "codex"): {
                "data": {
                    "repository": {
                        "pullRequests": {
                            "nodes": [
                                {
                                    "number": 99999,
                                    "title": "Add model",
                                    "url": "https://github.com/openai/codex/pull/99999",
                                    "updatedAt": "2026-12-11T07:00:00Z",
                                    "body": "Redacted body",
                                    "userContentEdits": {
                                        "totalCount": 2,
                                        "nodes": [
                                            {"editedAt": "2026-12-11T07:00:00Z", "diff": "Redacted body"},
                                            {"editedAt": "2026-12-11T06:55:00Z", "diff": "Added gpt-6.3-astra"},
                                        ],
                                    },
                                }
                            ]
                        },
                        "issues": {"nodes": []},
                    }
                }
            },
            ("BerriAI", "litellm"): {
                "data": {
                    "repository": {
                        "pullRequests": {
                            "nodes": [
                                {
                                    "number": 57999,
                                    "title": "Add model",
                                    "url": "https://github.com/BerriAI/litellm/pull/57999",
                                    "updatedAt": "2026-12-11T07:00:00Z",
                                    "body": "Redacted body",
                                    "userContentEdits": {
                                        "totalCount": 2,
                                        "nodes": [
                                            {"editedAt": "2026-12-11T07:00:00Z", "diff": "Redacted body"},
                                            {"editedAt": "2026-12-11T06:55:00Z", "diff": "Added gemini-4-krypton"},
                                        ],
                                    },
                                }
                            ]
                        },
                        "issues": {"nodes": []},
                    }
                }
            },
        }

        def _fake_query(query, variables, token, timeout=12):
            return fake_graphql.get(
                (variables["owner"], variables["name"]),
                {"data": {"repository": {"pullRequests": {"nodes": []}, "issues": {"nodes": []}}}},
            )

        baselines = {"github_scrub_watch": {"last_checked": "2026-12-11T00:00:00+00:00", "seen_events": []}}
        with patch.dict("os.environ", {"GITHUB_TOKEN": "dummy"}), patch.object(
            scanner, "_github_graphql_query", side_effect=_fake_query
        ):
            cards, changed = scanner._scan_github_pr_scrubs(baselines, set())

        self.assertTrue(changed)
        by_repo = {c["links"][0]["label"]: c for c in cards}
        self.assertIn("openai/codex #99999", by_repo)
        self.assertFalse(by_repo["openai/codex #99999"].get("skip_discord", False))
        self.assertIn("BerriAI/litellm #57999", by_repo)
        self.assertTrue(by_repo["BerriAI/litellm #57999"].get("skip_discord", False))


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

    def test_allows_genuinely_new_hf_repo_and_fails_open(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        only_self = [{"id": "deepseek-ai/DeepSeek-V5", "createdAt": "2026-12-11T03:00:00.000Z"}]
        with patch.object(scanners, "_http_get_json", return_value=only_self):
            self.assertFalse(
                scanner._is_existing_hf_mirror("deepseek-ai/DeepSeek-V5", "2026-12-11T03:00:00.000Z")
            )
        with patch.object(scanners, "_http_get_json", side_effect=RuntimeError("timeout")):
            self.assertFalse(
                scanner._is_existing_hf_mirror("deepseek-ai/DeepSeek-V5", "2026-12-11T03:00:00.000Z")
            )


class TestRetiredNoisyCards(unittest.TestCase):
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
