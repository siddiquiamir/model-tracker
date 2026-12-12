import contextlib
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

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
            "New Antigravity CLI RPC",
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
        self.assertEqual(resolve_card_headline(story), "New Google model in cloud quotas")

    def test_binary_or_ide_leak_uses_model_id_headline(self):
        story = {
            "kind": "leak",
            "provider_slug": "xai",
            "provider_name": "xAI",
            "sources": [{"scanner": "ide-build-diff", "label": "Cursor IDE"}],
            "models": [{"id": "grok-4.7-cyber-red"}, {"id": "grok-4.7-bio"}],
        }
        self.assertEqual(resolve_card_headline(story), "New model ID in Cursor IDE")

    def test_live_api_headline_is_short_new_provider_model(self):
        # Live /models listings are release-grade: short "New {Provider} Model"
        # headline (source surface stays in the pill/source lines), matching
        # competitor tracker cards instead of the truncating "Listed on …".
        story = {
            "kind": "release",
            "provider_slug": "google",
            "provider_name": "Google",
            "sources": [{"scanner": "live-api-diff", "label": "Gemini Live API"}],
            "models": [{"id": "gemini-nano-banana-3"}],
        }
        self.assertEqual(resolve_card_headline(story), "New Google Model")

    def test_gateway_update_uses_its_own_source_not_the_creators_older_specs(self):
        creator = {
            "id": "google-api", "scanner": "live-api-diff", "models": [{"id": "gemini-4-example"}],
            "provider_slug": "google", "detected_at": "2026-12-09T12:00:00Z",
            "context_length": 131072, "account_visible": True, "input_modalities": ["video"],
        }
        gateway = {
            "id": "opencode", "scanner": "gateway-radar", "gateway_name": "OpenCode Zen",
            "models": creator["models"], "detected_at": "2026-12-10T11:14:00Z",
            "links": [{"url": "https://opencode.ai/zen/v1/models"}],
        }
        story, = build_stories([gateway, creator], pricing_catalog=PricingCatalog({}))
        self.assertEqual(story["provider_slug"], "google")
        self.assertEqual(resolve_card_headline(story), "Listed on OpenCode Zen")
        self.assertEqual(story["active_source"]["url"], gateway["links"][0]["url"])
        for field in ("account_visible", "context_length", "input_modalities"):
            self.assertNotIn(field, story)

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

    def test_gateway_embed_reports_exact_route_not_other_sources_family_variants(self):
        from tracker.notifiers import build_story_embed
        from tracker.stories import story_x_text

        older = {
            "id": "older", "scanner": "openrouter", "detected_at": "2026-12-09T12:00:00Z",
            "models": [{"id": "qwen/qwen4-35b-a3b"}, {"id": "qwen/qwen4-35b-a3b-fast"}],
        }
        newer = {
            "id": "newer", "scanner": "gateway-radar", "gateway_name": "Example gateway",
            "detected_at": "2026-12-10T12:00:00Z", "models": [{"id": "Qwen/Qwen4-35B-A3B:batch"}],
        }
        story = next(s for s in build_stories([older, newer], pricing_catalog=PricingCatalog({}))
                     if s["active_source"]["label"] == "Example gateway")
        for text in (build_story_embed(story)["description"], story_x_text(story)):
            self.assertIn("Qwen/Qwen4-35B-A3B:batch", text)
            self.assertNotIn("a3b-fast", text.lower())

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

    def test_authoritative_scanner_cli_insights_cards_preserved_across_scans(self):
        from datetime import datetime, timezone
        from tracker import engine as eng_mod, novelty as nov_mod, pricing as pr_mod

        now_iso = datetime.now(timezone.utc).isoformat()
        older_insiders_card = {
            "id": "cli-insights-antigravity-insiders-2.39.0-1.0.20261209054036__Insiders_",
            "category": "cli-insights",
            "scanner": "antigravity",
            "header": "CLI INSIGHTS · GOOGLE",
            "title": "New Antigravity Insiders Insights",
            "provider_slug": "google",
            "provider_name": "Google",
            "accent_color": "#4285F4",
            "models": [],
            "cli_insights": [
                {"topic": "Computer Use & Desktop Control", "text": "New `enable-agy-hub-cua-shell` flag."},
            ],
            "insights_version": "2.39.0 -> 1.0.20261209054036 (Insiders)",
            "links": [],
            "detected_at": now_iso,
        }
        newer_insiders_card = {
            "id": "cli-insights-antigravity-insiders-2.39.0-1.0.20261209110031__Insiders_",
            "category": "cli-insights",
            "scanner": "antigravity",
            "header": "CLI INSIGHTS · GOOGLE",
            "title": "New Antigravity Insiders Insights",
            "provider_slug": "google",
            "provider_name": "Google",
            "accent_color": "#4285F4",
            "models": [],
            "cli_insights": [
                {"topic": "Computer Use & Desktop Control", "text": "New `ax_menu` token."},
            ],
            "insights_version": "2.39.0 -> 1.0.20261209110031 (Insiders)",
            "links": [],
            "detected_at": now_iso,
        }

        eng = eng_mod.TrackerEngine()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            data_dir = root / "data"
            docs_dir = root / "docs_data"
            feed_file = data_dir / "feed.json"
            data_dir.mkdir(parents=True, exist_ok=True)
            feed_file.write_text(json.dumps({"cards": [older_insiders_card], "stories": []}), encoding="utf-8")

            with contextlib.ExitStack() as stack:
                for target, kw in [
                    ((eng.npm_scanner, "scan"), {"return_value": []}),
                    ((eng.ag_acp_scanner, "scan"), {"return_value": []}),
                    ((eng.docs_scanner, "scan"), {"return_value": []}),
                    ((eng.high_alpha_scanner, "scan"), {"return_value": []}),
                    ((eng.ag_scanner, "scan"), {"return_value": [newer_insiders_card]}),
                    ((eng.ag_ide_scanner, "scan"), {"return_value": []}),
                    ((eng.ag_cli_scanner, "scan"), {"return_value": []}),
                    ((eng.cli_insights_scanner, "scan"), {"return_value": []}),
                    ((eng.kimi_router_scanner, "scan"), {"return_value": []}),
                    ((eng.arena_scanner, "scan"), {"return_value": []}),
                    ((eng.hf_scanner, "scan"), {"return_value": []}),
                    ((eng.openai_spec_scanner, "scan"), {"return_value": []}),
                    ((eng, "intelligence_scanners"), {"new": []}),
                    ((pr_mod, "get_pricing_catalog"), {"return_value": PricingCatalog({})}),
                    ((nov_mod, "get_catalog"), {"return_value": nov_mod.ReleasedCatalog({})}),
                    ((eng_mod, "reconcile_identities"), {"return_value": {}}),
                    ((eng_mod, "DATA_DIR"), {"new": data_dir}),
                    ((eng_mod, "DOCS_DATA_DIR"), {"new": docs_dir}),
                    ((eng_mod, "FEED_FILE"), {"new": feed_file}),
                    ((eng_mod, "DOCS_FEED_FILE"), {"new": docs_dir / "feed.json"}),
                    ((eng_mod, "SEEN_FILE"), {"new": data_dir / "seen.json"}),
                    ((eng_mod, "SCANNER_RUNS_FILE"), {"new": root / "runs.json"}),
                ]:
                    stack.enter_context(patch.object(target[0], target[1], **kw))
                feed = eng.run_all_scans(notify_discord=False, fast_only=False)

        card_ids = {c["id"] for c in feed["cards"]}
        story_ids = {s["id"] for s in feed["stories"]}
        self.assertIn(older_insiders_card["id"], card_ids)
        self.assertIn(newer_insiders_card["id"], card_ids)
        self.assertEqual(len([c for c in feed["cards"] if c.get("cli_insights")]), 2)
        self.assertEqual(len([s for s in feed["stories"] if s.get("cli_insights")]), 2)


if __name__ == "__main__":
    unittest.main()
