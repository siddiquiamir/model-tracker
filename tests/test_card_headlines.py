import unittest

from tracker.card_renderer import resolve_card_headline
from tracker.engine import _is_retired_card
from tracker.extractor import clean_go_model_id
from tracker.stories import build_stories


class TestCardHeadlinesAndQuotaFilters(unittest.TestCase):
    def test_feature_rpc_headline_not_new_google_models(self):
        card = {
            "id": "ag-rpc-claimbankedquotaresettemporary",
            "category": "feature-rpc-diff",
            "is_feature_rpc": True,
            "card_headline": "New Antigravity Feature RPC",
            "scanner": "antigravity",
            "header": "ANTIGRAVITY FEATURE RPC · Google",
            "title": "Antigravity Claim Banked Quota Reset Temporary",
            "models": [
                {"id": "ClaimBankedQuotaResetTemporary", "name": "Claim Banked Quota Reset Temporary"},
                {
                    "id": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaResetTemporary",
                    "name": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaResetTemporary",
                },
            ],
            "provider_name": "Google",
            "provider_slug": "google",
            "detected_at": "2026-12-09T05:40:36Z",
        }
        self.assertEqual(resolve_card_headline(card), "New Antigravity Feature RPC")
        stories = build_stories([card])
        self.assertEqual(len(stories), 1)
        self.assertTrue(stories[0].get("is_feature_rpc"))
        self.assertEqual(resolve_card_headline(stories[0]), "New Antigravity Feature RPC")

    def test_legacy_feature_rpc_without_flags_still_gets_rpc_headline(self):
        legacy_story = {
            "id": "story-claim-banked",
            "kind": "leak",
            "provider_slug": "google",
            "provider_name": "Google",
            "sources": [{"scanner": "antigravity", "label": "Antigravity desktop build"}],
            "models": [
                {"id": "ClaimBankedQuotaResetTemporary"},
                {"id": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaResetTemporary"},
            ],
        }
        self.assertEqual(resolve_card_headline(legacy_story), "New Antigravity Feature RPC")

    def test_vertex_quota_uses_quota_id_headline(self):
        story = {
            "kind": "leak",
            "provider_slug": "google",
            "provider_name": "Google",
            "sources": [{"scanner": "vertex-ai-quotas", "label": "Vertex AI Quotas registry"}],
            "models": [{"id": "sonic-blast"}],
        }
        self.assertEqual(resolve_card_headline(story), "New Google Quota ID")

    def test_binary_or_ide_leak_uses_model_id_headline(self):
        story = {
            "kind": "leak",
            "provider_slug": "xai",
            "provider_name": "xAI",
            "sources": [{"scanner": "ide-build-diff", "label": "Cursor IDE"}],
            "models": [{"id": "grok-4.7-cyber-red"}, {"id": "grok-4.7-bio"}],
        }
        self.assertEqual(resolve_card_headline(story), "New xAI Model IDs")

    def test_confirmed_release_keeps_new_model_headline(self):
        story = {
            "kind": "release",
            "provider_slug": "google",
            "provider_name": "Google",
            "sources": [{"scanner": "live-api-diff", "label": "Gemini Live API"}],
            "models": [{"id": "gemini-nano-banana-3"}],
        }
        self.assertEqual(resolve_card_headline(story), "New Google Model")

    def test_metadata_diff_uses_diff_title(self):
        story = {
            "kind": "registry",
            "is_metadata_diff": True,
            "title": "Google: Gemma 4 26B Spec Diff",
            "provider_slug": "google",
            "provider_name": "Google",
            "models": [{"id": "gemma-4-26b-a4b-it"}],
        }
        self.assertEqual(resolve_card_headline(story), "Google: Gemma 4 26B Spec Diff")

    def test_quota_bucket_ids_filtered_and_retired(self):
        self.assertEqual(clean_go_model_id("gemini-google-teamfood-wtu"), "")
        self.assertEqual(clean_go_model_id("gemini-google-teamfood-wtu-v2"), "")
        self.assertEqual(clean_go_model_id("gemini-google-teamfood"), "")
        self.assertEqual(clean_go_model_id("gemini-5h"), "")
        self.assertEqual(clean_go_model_id("gemini-weekly"), "")
        # Real Gemini 4 models must still pass cleanly
        self.assertEqual(clean_go_model_id("gemini-4-neon"), "gemini-4-neon")
        self.assertEqual(clean_go_model_id("gemini-4-carbon-teamfood"), "gemini-4-carbon-teamfood")
        self.assertTrue(
            _is_retired_card({"id": "ag-2.39.0-1.0.20261209054036__Insiders_-gemini-google-teamfood"})
        )


if __name__ == "__main__":
    unittest.main()
