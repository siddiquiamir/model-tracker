import unittest

from tracker.card_renderer import resolve_card_headline
from tracker.cli_insights import summarize_cli_insights
from tracker.engine import _is_retired_card
from tracker.extractor import clean_go_model_id
from tracker.pricing import PricingCatalog
from tracker.scanners import (
    _trim_go_rodata_method,
    extract_antigravity_feature_rpcs,
    extract_antigravity_upcoming_features,
)
from tracker.stories import build_stories


class TestCardHeadlinesAndQuotaFilters(unittest.TestCase):
    def test_feature_rpc_headline_not_new_google_models(self):
        card = {
            "id": "ag-rpc-claimbankedquotareset",
            "category": "feature-rpc-diff",
            "is_feature_rpc": True,
            "card_headline": "New Antigravity RPC",
            "scanner": "antigravity",
            "header": "ANTIGRAVITY FEATURE RPC · Google",
            "title": "Antigravity Claim Banked Quota Reset",
            "models": [
                {"id": "ClaimBankedQuotaReset", "name": "Claim Banked Quota Reset"},
                {
                    "id": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaReset",
                    "name": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaReset",
                },
            ],
            "provider_name": "Google",
            "provider_slug": "google",
            "detected_at": "2026-12-09T05:40:36Z",
        }
        self.assertEqual(resolve_card_headline(card), "New Antigravity RPC")
        stories = build_stories([card], pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        self.assertTrue(stories[0].get("is_feature_rpc"))
        self.assertEqual(resolve_card_headline(stories[0]), "New Antigravity RPC")
        # Legacy stored headline is normalized so PNG cards never truncate
        self.assertEqual(
            resolve_card_headline({"card_headline": "New Antigravity Feature RPC"}),
            "New Antigravity RPC",
        )
        self.assertEqual(
            resolve_card_headline({"card_headline": "New Antigravity CLI RPC"}),
            "New AGY CLI RPC",
        )

    def test_legacy_feature_rpc_without_flags_still_gets_rpc_headline(self):
        legacy_story = {
            "id": "story-claim-banked",
            "kind": "leak",
            "provider_slug": "google",
            "provider_name": "Google",
            "sources": [{"scanner": "antigravity", "label": "Antigravity desktop build"}],
            "models": [
                {"id": "ClaimBankedQuotaReset"},
                {"id": "/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaReset"},
            ],
        }
        self.assertEqual(resolve_card_headline(legacy_story), "New Antigravity RPC")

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
        self.assertTrue(
            _is_retired_card({"id": "ag-rpc-claimbankedquotaresettemporary"})
        )

    def test_go_rodata_glued_rpc_suffixes_trimmed(self):
        # 1. Protobuf anchor trims both capitalized ("Temporary", "The") and lowercase ("cloud", "m") Go .rodata glue
        rodata = (
            b"/google.gca.aicode.v1main.PredictionService/ClaimBankedQuotaResetcloud history..."
            b"/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaResetTemporary failure..."
            b"ClaimBankedQuotaResetRequestClaimBankedQuotaResetResponse"
            b"SteerTaskRequestReadMcpAppResourceRequest"
            b"ClaimBankedQuotaResetV2Request"
        )
        rpcs = extract_antigravity_feature_rpcs(rodata)
        self.assertIn("ClaimBankedQuotaReset", rpcs)
        self.assertNotIn("ClaimBankedQuotaResetTemporary", rpcs)
        self.assertNotIn("ClaimBankedQuotaResetcloud", rpcs)
        self.assertEqual(
            _trim_go_rodata_method("SteerTaskThe", ["SteerTaskThe"], rodata),
            "SteerTask",
        )
        self.assertEqual(
            _trim_go_rodata_method("ReadMcpAppResourcem", ["ReadMcpAppResourcem"], rodata),
            "ReadMcpAppResource",
        )
        # Genuine extended RPC with its own Request proto must NOT be trimmed
        self.assertEqual(
            _trim_go_rodata_method("ClaimBankedQuotaResetV2", ["ClaimBankedQuotaResetV2"], rodata),
            "ClaimBankedQuotaResetV2",
        )
        # 2. Cross-service LCP fallback works even when Request/Response symbols are outside the slice
        partial_rodata = (
            b"/google.gca.aicode.v1main.PredictionService/ClaimBankedQuotaResetcloud"
            b"/google.internal.cloud.code.v1internal.PredictionService/ClaimBankedQuotaResetTemporary"
        )
        self.assertEqual(
            _trim_go_rodata_method(
                "ClaimBankedQuotaResetTemporary",
                ["ClaimBankedQuotaResetcloud", "ClaimBankedQuotaResetTemporary"],
                partial_rodata,
            ),
            "ClaimBankedQuotaReset",
        )

    def test_antigravity_kebab_flags_and_cua_tokens_extracted_and_grouped(self):
        old_rodata = (
            b"enable-agy-hub-cua-macos\x00"
            b"/google.internal.cloud.code.v1internal.PredictionService/RequestAgentQuota\x00"
            b"GenerateAgentAvatars\x00"
        )
        new_rodata = old_rodata + (
            b"enable-agy-hub-cua-shell\x00"
            b"resolve_apps\x00"
            b"vpixelbot:v1\x00"
        )
        old_feats = extract_antigravity_upcoming_features(old_rodata)
        new_feats = extract_antigravity_upcoming_features(new_rodata)
        added_flags = set(new_feats["flags"]) - set(old_feats["flags"])
        self.assertEqual(
            added_flags,
            {"enable-agy-hub-cua-shell", "resolve_apps", "vpixelbot:v1"},
        )
        insights = summarize_cli_insights(
            tool_name="Antigravity Insiders",
            old_ver="1.0.20261209010753",
            new_ver="1.0.20261209054036",
            raw_bullets=[],
            binary_deltas={"feature_rpcs": [], "feature_flags": sorted(added_flags)},
            max_items=4,
        )
        topics = {item["topic"] for item in insights}
        self.assertIn("Computer Use & Desktop Control", topics)
        self.assertIn("Agent Avatars & Personas", topics)


if __name__ == "__main__":
    unittest.main()
