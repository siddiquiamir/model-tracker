"""Unit tests for provider attribution fixes, @StatsWire card rendering, and Discord PNG delivery."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch

from tracker.card_renderer import card_filename, render_alert_card_png
from tracker.extractor import infer_provider, is_legacy_model_id
from tracker.notifiers import build_multipart_webhook_body, build_story_embed, send_discord_webhook
from tracker.pricing import PricingCatalog
from tracker.stories import build_stories, story_key


class TestProviderAttributionAndCards(unittest.TestCase):
    def test_story_embed_links_the_source_it_names(self) -> None:
        stale = {"label": "Earlier registry", "url": "https://example.org/registry", "scanner": "litellm"}
        active = {"label": "Vendor catalog", "url": "https://example.org/catalog", "scanner": "live-api-diff"}
        story = {"id": "story-example", "sources": [stale, active], "active_source": active,
                 "detected_at": "2026-11-19T04:02:03+00:00", "title": "Example"}
        embed = build_story_embed(story)
        self.assertEqual(embed["url"], active["url"])
        self.assertIn("`Vendor catalog`", embed["description"])
        self.assertIn("github.io/modelpulse/", embed["description"])

    def test_google_genie_and_lyria_story_stays_google(self) -> None:
        self.assertEqual(infer_provider("genie-4")["slug"], "google")
        self.assertEqual(infer_provider("lyria-realtime")["slug"], "google")
        self.assertEqual(infer_provider("gemini-4-neon")["slug"], "google")
        self.assertEqual(infer_provider("paper-volcano-vertex")["slug"], "google")
        self.assertEqual(infer_provider("beluga-thinking-high")["slug"], "google")
        self.assertEqual(infer_provider("narwhal")["slug"], "google")
        self.assertEqual(infer_provider("models/cobalt")["slug"], "openrouter")
        self.assertEqual(infer_provider("cobalt-preview")["slug"], "google")
        self.assertEqual(infer_provider("mai-image-2.7")["slug"], "microsoft")

        card = {
            "id": "vertex-quota-google-8ee555ac",
            "category": "cli-sdk-diff",
            "scanner": "vertex-ai-quotas",
            "header": "GOOGLE CLOUD QUOTA REGISTRY · GOOGLE",
            "title": "New GOOGLE Model(s) on Google Gemini API: genie-4, lyria-realtime",
            "models": [
                {"id": "genie-4", "name": "base_model:genie-4"},
                {"id": "lyria-realtime", "name": "base_model:lyria-realtime"},
            ],
            "provider_name": "GOOGLE",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "links": [{"label": "GCP Quotas", "url": "https://console.cloud.google.com/iam-admin/quotas"}],
            "detected_at": "2026-11-19T04:02:03+00:00",
        }
        stories = build_stories([card], now=datetime(2026, 11, 20, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["provider_slug"], "google")
        self.assertEqual(st["provider_name"], "Google")
        self.assertEqual(st["header"], "LEAK · GOOGLE")

    def test_unknown_second_variant_does_not_clobber_single_lab_story(self) -> None:
        card = {
            "id": "gw-gemini-decision",
            "category": "gateway-radar",
            "scanner": "gateway-radar",
            "header": "VERCEL AI GATEWAY CATALOG · GOOGLE",
            "title": "Gemini Decision 1",
            "models": [
                {"id": "gemini-decision-1", "name": "Gemini Decision 1"},
                {"id": "custom-unmapped-alias", "name": "Custom Alias"},
            ],
            "provider_name": "GOOGLE",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "links": [{"label": "Vercel AI Gateway", "url": "https://ai-gateway.vercel.sh/v1/models"}],
            "detected_at": "2026-11-19T10:39:36+00:00",
        }
        stories = build_stories([card], now=datetime(2026, 11, 20, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))
        self.assertEqual(stories[0]["provider_slug"], "google")
        self.assertEqual(stories[0]["provider_name"], "Google")

    def test_render_story_and_diff_cards_produce_valid_png(self) -> None:
        story = {
            "id": "story-genie-4",
            "group": "genie-4",
            "kind": "leak",
            "title": "Genie 4",
            "provider_slug": "google",
            "provider_name": "Google",
            "accent_color": "#38bdf8",
            "detected_at": "2026-11-19T04:02:03+00:00",
            "updated_at": "2026-11-19T04:02:03+00:00",
            "first_source": "Vertex AI Quotas registry",
            "pricing": "$1.50 / $9.00",
            "codenames": ["genie"],
            "models": [
                {"id": "genie-4", "name": "base_model:genie-4"},
                {"id": "lyria-realtime", "name": "base_model:lyria-realtime"},
            ],
            "sources": [
                {
                    "label": "Vertex AI Quotas registry",
                    "scanner": "vertex-ai-quotas",
                    "detected_at": "2026-11-19T04:02:03+00:00",
                    "title": "New GOOGLE Model(s) on Google Gemini API: genie-4, lyria-realtime",
                    "url": "https://console.cloud.google.com/iam-admin/quotas",
                }
            ],
            "source_count": 1,
            "header": "LEAK · GOOGLE",
            "x_post_text": "🚨 LEAK: Genie 4 by Google",
        }
        png = render_alert_card_png(story)
        self.assertIsNotNone(png)
        assert png is not None
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(png), 10_000)
        # Verify exact 1200x630 (1.90:1) X & Discord uncropped Retina dimensions from PNG IHDR
        width = int.from_bytes(png[16:20], "big")
        height = int.from_bytes(png[20:24], "big")
        self.assertEqual(width, 1200)
        self.assertGreaterEqual(height, 630)
        self.assertLessEqual(width / height, 2.0)
        self.assertGreaterEqual(width / height, 0.75)
        self.assertEqual(card_filename(story), "statswire-genie-4.png")

    def test_send_discord_webhook_attaches_png_card_multipart(self) -> None:
        story = {
            "id": "story-genie-4",
            "group": "genie-4",
            "kind": "leak",
            "title": "Genie 4",
            "provider_slug": "google",
            "provider_name": "Google",
            "accent_color": "#38bdf8",
            "detected_at": "2026-11-19T04:02:03+00:00",
            "updated_at": "2026-11-19T04:02:03+00:00",
            "first_source": "Vertex AI Quotas registry",
            "models": [{"id": "genie-4", "name": "Genie 4"}],
            "sources": [
                {
                    "label": "Vertex AI Quotas registry",
                    "scanner": "vertex-ai-quotas",
                    "detected_at": "2026-11-19T04:02:03+00:00",
                    "title": "New GOOGLE Model(s) on Google Gemini API: genie-4",
                    "url": "https://console.cloud.google.com/iam-admin/quotas",
                }
            ],
            "source_count": 1,
            "header": "LEAK · GOOGLE",
            "x_post_text": "🚨 LEAK: Genie 4 by Google",
        }

        captured = {}

        class _FakeResp:
            status = 200

            def read(self):
                return b'{"id":"123456789012345678","content":"not retained"}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=20):
            captured["content_type"] = req.get_header("Content-type")
            captured["data"] = req.data
            captured["url"] = req.full_url
            return _FakeResp()

        with patch("tracker.notifiers.urllib.request.urlopen", side_effect=_fake_urlopen):
            ok = send_discord_webhook(
                [story],
                webhook_url="https://discord.com/api/webhooks/test/token?thread_id=42&wait=false",
                embed_builder=build_story_embed,
                attach_card=True,
            )

        self.assertEqual(ok, {"story-genie-4": "123456789012345678"})
        self.assertTrue(captured["url"].endswith("?thread_id=42&wait=true"))
        self.assertTrue(captured["content_type"].startswith("multipart/form-data; boundary="))
        self.assertIn(b'name="payload_json"', captured["data"])
        self.assertIn(b'name="files[0]"; filename="statswire-genie-4.png"', captured["data"])
        self.assertIn(b"attachment://statswire-genie-4.png", captured["data"])
        self.assertIn(b"\x89PNG\r\n\x1a\n", captured["data"])

        # Verify multipart helper structure directly
        body, ctype = build_multipart_webhook_body({"username": "Test"}, "card.png", b"\x89PNGtest")
        self.assertIn("multipart/form-data; boundary=", ctype)
        self.assertIn(b'"username": "Test"', body)
        self.assertIn(b"\x89PNGtest", body)

    def test_false_flag_guards_prevent_bare_gpt_merge_and_azure_claude_badge(self) -> None:
        # Bare family collisions must not merge gpt-default and gpt-chat-latest into "gpt"
        self.assertNotEqual(story_key("gpt-default"), "gpt")
        self.assertNotEqual(story_key("gpt-chat-latest"), "gpt")
        self.assertNotEqual(story_key("gpt-default"), story_key("gpt-chat-latest"))

        # Legacy / placeholder IDs are blocked from firing false leaks
        for bad in ("gpt-default", "gpt-chat-latest", "mistral-common", "gpt-5-1-codex-max-system-card", "imagen-4.0-generate"):
            self.assertTrue(is_legacy_model_id(bad), f"Expected legacy/placeholder: {bad}")

        # Host reseller (Azure) must not override Anthropic attribution on Claude models
        card = {
            "id": "ide-claude-mythos",
            "scanner": "ide-build-diff",
            "header": "IDE DIFF · AZURE",
            "title": "Claude Mythos 5.3",
            "models": [{"id": "claude-mythos-5-3", "name": "Claude Mythos 5.3"}],
            "provider_name": "Azure",
            "provider_slug": "azure",
            "accent_color": "#38bdf8",
            "detected_at": "2026-11-24T01:00:00+00:00",
        }
        stories = build_stories([card], now=datetime(2026, 11, 25, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))
        self.assertEqual(stories[0]["provider_slug"], "anthropic")
        self.assertEqual(stories[0]["provider_name"], "Anthropic")

    def test_antigravity_cli_scanner_streams_tar_gz_and_diffs_models_and_rpcs(self) -> None:
        import gzip
        import io
        import tempfile
        import pathlib
        from tracker import scanners as sc_mod

        old_payload = gzip.compress(b"binary header gemini-4-neon footer")
        new_payload = gzip.compress(
            b"binary header gemini-4-neon gemini-4-hydrogen-low gemini-4-argon-medium "
            b"/google.gca.aicode.v1main.PredictionService/ClaimBankedQuotaReset\x00"
        )

        class _FakeResp(io.BytesIO):
            headers = {"Last-Modified": "Sun, 29 Nov 2026 01:11:30 GMT"}
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_urlopen(req, timeout=90):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            return _FakeResp(new_payload if "1.5.20" in url else old_payload)

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(sc_mod, "CACHE_DIR", pathlib.Path(tmp)), \
                 patch("urllib.request.urlopen", side_effect=fake_urlopen):
                cli = sc_mod.AntigravityCliScanner()
                old_b = {"version": "1.5.19", "execution_id": "111", "archive_url": "https://x/1.5.19.tar.gz", "feed_url": "https://x/releases"}
                new_b = {"version": "1.5.20", "execution_id": "222", "archive_url": "https://x/1.5.20.tar.gz", "feed_url": "https://x/releases"}
                cards = cli.diff_two_builds(old_b, new_b, include_feature_rpcs=True)

        mids = {m["id"] for c in cards for m in c.get("models", [])}
        self.assertIn("gemini-4-hydrogen-low", mids)
        self.assertIn("gemini-4-argon-medium", mids)
        self.assertIn("ClaimBankedQuotaReset", mids)
        self.assertTrue(all(c["scanner"] == "antigravity-cli" for c in cards))

    def test_go_rodata_glued_prose_does_not_create_false_model_diff(self) -> None:
        from tracker.extractor import extract_models_from_bytes

        old_blob = b"orionfire;/aistudio/gemini-v4s-jarvis-scsummary store: reconcile func failed: %v"
        new_blob = b"orionfire;/aistudio/gemini-v4s-jarvis-scgranular trajectory is not yet available"
        old_models = extract_models_from_bytes(old_blob)
        new_models = extract_models_from_bytes(new_blob)
        self.assertEqual(old_models, {"gemini-v4s-jarvis-sc"})
        self.assertEqual(new_models, {"gemini-v4s-jarvis-sc"})
        self.assertEqual(new_models - old_models, set())

    def test_provider_docs_only_emits_first_party_model_link_delta(self) -> None:
        from tracker import scanners as sc_mod

        index = "- [MiniMax-M3.1](/docs/models/minimax-m3.1.md)"

        def fake_get_text(url, timeout=12, **kwargs):
            if "githubusercontent.com" in url:
                return '{"model":{"enum":["glm-5.3-flashx-legal"]}}'
            if "minimax" in url:
                return index
            return ""

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        key, name, slug, color, _, docs, pat = scanner.PROVIDER_OPENAPI_SOURCES[-1]
        mirror = ("mirror-" + key, name, slug, color, "https://raw.githubusercontent.com/other/cache.json", docs, pat)
        baselines = {"provider_openapi_enums": {"minimax-docs-cn": ["untrusted-old-entry"]}}
        with patch.object(scanner, "PROVIDER_OPENAPI_SOURCES", [mirror, *scanner.PROVIDER_OPENAPI_SOURCES]), \
             patch.object(scanner, "_fetch_provider_doc_index", side_effect=fake_get_text) as get:
            self.assertEqual(scanner._scan_provider_openapi_specs(baselines, set()), ([], True))
            index += (
                "\nMiniMax-M4 in a quickstart"
                "\n- [MiniMax-M4](https://other.invalid/docs/models/minimax-m4.md)"
                "\n- [MiniMax-M4](/docs/examples/minimax-m4.md)"
                "\n```\n- [MiniMax-M4](/docs/models/minimax-m4.md)\n```"
            )
            self.assertEqual(scanner._scan_provider_openapi_specs(baselines, set()), ([], False))
            index += "\n- [MiniMax-M4](/docs/models/minimax-m4.md)"
            cards, changed = scanner._scan_provider_openapi_specs(baselines, known_canon=set())
            self.assertEqual(scanner._scan_provider_openapi_specs(baselines, set()), ([], False))
            self.assertFalse(any("githubusercontent" in call.args[0] for call in get.call_args_list))

        self.assertTrue(changed)
        mm_cards = [c for c in cards if c.get("provider_slug") == "minimax"]
        self.assertEqual(len(mm_cards), 1)
        self.assertEqual(mm_cards[0]["models"][0]["id"], "minimax-m4")
        self.assertEqual(mm_cards[0]["build_label"], "Official Docs")
        self.assertIn("OFFICIAL DOCS DIFF", mm_cards[0]["header"])
        self.assertIn("lists identifier", mm_cards[0]["title"])
        self.assertIn("+ [minimax-m4]", mm_cards[0]["evidence_diff"])

    def test_openrouter_all_modalities_metadata_propagates_to_story_discord_and_png(self) -> None:
        from tracker import scanners as sc_mod

        now_ts = int(__import__("time").time())
        base_models = [{"id": f"vendor/model-{i}", "name": f"Model {i}", "created": now_ts - 86400 * 30} for i in range(55)]
        new_model = {
            "id": "minimax/minimax-m4",
            "name": "MiniMax: MiniMax M4",
            "created": now_ts,
            "context_length": 1000000,
            "architecture": {
                "input_modalities": ["text", "image", "video"],
                "output_modalities": ["text"],
            },
            "pricing": {"prompt": "0.0000008", "completion": "0.0000031"},
        }
        seen_urls = []

        def fake_get_json(url, timeout=12, **kwargs):
            seen_urls.append(url)
            if "api/v1/models" in url:
                return {"data": [*base_models, new_model]}
            return {"data": []}

        baselines = {
            "openrouter_models_v2": [m["id"] for m in base_models],
            "openrouter_all_modalities_seeded": True,
        }
        scanner = sc_mod.KimiCodeAndRouterScanner()
        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            cards = scanner._scan_openrouter(baselines, "2026-12-04T08:00:00+00:00")

        self.assertTrue(any("output_modalities=all" in u for u in seen_urls))
        self.assertEqual(len(cards), 1)
        c = cards[0]
        self.assertEqual(c["context_length"], 1000000)
        self.assertEqual(c["input_modalities"], ["text", "image", "video"])
        self.assertEqual(c["output_modalities"], ["text"])
        self.assertEqual(c["pricing"], "$0.80 / $3.10 per 1M")

        stories = build_stories(cards, pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["context_length"], 1000000)
        self.assertEqual(st["input_modalities"], ["text", "image", "video"])
        self.assertEqual(st["output_modalities"], ["text"])

        embed = build_story_embed(st)
        self.assertIn("Context: **1,000,000**", embed["description"])
        self.assertIn("✍️ 🖼️ 🎬", embed["description"])
        png = render_alert_card_png(st)
        self.assertIsNotNone(png)
        assert png is not None
        self.assertEqual(int.from_bytes(png[16:20], "big"), 1200)

    def test_live_provider_api_zai_account_visible_and_transient_pull_detection(self) -> None:
        from tracker import scanners as sc_mod

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines = {
            "live_provider_api_models": {
                "zai": ["glm-5.3", "glm-5.3-flash", "glm-4.5"],
                "openai": ["gpt-5.2", "gpt-5.3", "gpt-5.4", "rc-ada-or-vm"],
            },
            "live_provider_api_current": {
                "zai": ["glm-5.3", "glm-5.3-flash", "glm-4.5"],
                "openai": ["gpt-5.2", "gpt-5.3", "gpt-5.4", "rc-ada-or-vm"],
            },
        }

        def fake_get_json(url, timeout=12, **kwargs):
            if "api.z.ai" in url:
                return {"data": [{"id": "glm-5.3"}, {"id": "glm-5.3-flash"}, {"id": "glm-4.5"}, {"id": "glm-5.4"}]}
            if "api.openai.com" in url:
                # rc-ada-or-vm was silently pulled!
                return {"data": [{"id": "gpt-5.2"}, {"id": "gpt-5.3"}, {"id": "gpt-5.4"}]}
            return {"data": []}

        env = {"ZAI_API_KEY": "test-zai-key", "OPENAI_API_KEY": "test-openai-key"}
        with patch.dict("os.environ", env, clear=False), \
             patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            cards, changed = scanner._scan_live_provider_apis(baselines)

        self.assertTrue(changed)
        zai_cards = [c for c in cards if c.get("provider_slug") == "zai"]
        self.assertEqual(len(zai_cards), 1)
        self.assertTrue(zai_cards[0].get("account_visible"))
        self.assertEqual(zai_cards[0]["models"][0]["id"], "glm-5.4")

        pull_cards = [c for c in cards if c.get("pulled_from_api")]
        self.assertEqual(len(pull_cards), 1)
        self.assertEqual(pull_cards[0]["provider_slug"], "openai")
        self.assertEqual(pull_cards[0]["models"][0]["id"], "rc-ada-or-vm")

        # Second scan with same snapshot must NOT re-fire the pull alert
        with patch.dict("os.environ", env, clear=False), \
             patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            cards2, _ = scanner._scan_live_provider_apis(baselines)
        self.assertEqual(cards2, [])

    def test_fast_only_scan_runs_only_fast_scanners(self) -> None:
        import pathlib, tempfile
        from tracker import engine as eng_mod, novelty as nov_mod, pricing as pr_mod

        engine = eng_mod.TrackerEngine()
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with patch.object(engine.high_alpha_scanner, "scan_fast", side_effect=lambda: calls.append("high-alpha-fast") or []), \
                 patch.object(engine.kimi_router_scanner, "scan_openrouter_only", side_effect=lambda: calls.append("openrouter-fast") or []), \
                 patch.object(engine.npm_scanner, "scan", side_effect=AssertionError("heavy npm scanner must not run in fast mode")), \
                 patch.object(engine.ag_scanner, "scan", side_effect=AssertionError("heavy antigravity scanner must not run in fast mode")), \
                 patch.object(pr_mod, "get_pricing_catalog", return_value=PricingCatalog({})), \
                 patch.object(nov_mod, "get_catalog", return_value=nov_mod.ReleasedCatalog({})), \
                 patch.object(eng_mod, "reconcile_identities", return_value={}), \
                 patch.object(eng_mod, "DATA_DIR", root / "data"), \
                 patch.object(eng_mod, "DOCS_DATA_DIR", root / "docs_data"), \
                 patch.object(eng_mod, "FEED_FILE", root / "data" / "feed.json"), \
                 patch.object(eng_mod, "DOCS_FEED_FILE", root / "docs_data" / "feed.json"), \
                 patch.object(eng_mod, "SEEN_FILE", root / "data" / "seen.json"), \
                 patch.object(eng_mod, "SCANNER_RUNS_FILE", root / "runs.json"):
                feed = engine.run_all_scans(notify_discord=False, fast_only=True)

        self.assertEqual(calls, ["high-alpha-fast", "openrouter-fast"])
        self.assertEqual(feed["stats"]["scan_mode"], "fast")

    def test_archive_members_ignores_large_non_useful_binary_member(self) -> None:
        import io, zipfile
        from tracker import intelligence as intel_mod

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("resources/app/models.json", '{"model_id": "gemini-4-live"}')
            zf.writestr("libchromium.so", b"\x00" * 4096)

        with patch.object(intel_mod, "MAX_MEMBER", 1024):
            found = list(intel_mod.archive_members(buf.getvalue(), "desktop.zip", download_limit=10_000_000, expanded_limit=10_000_000))
        self.assertEqual([name for name, _ in found], ["resources/app/models.json"])

    def test_reseller_and_quantizer_prefixes_do_not_clobber_minimax_or_qwen(self) -> None:
        cards = [
            {
                "id": "intel-concentrate-minimax",
                "scanner": "models-dev-api",
                "intelligence": True,
                "family": "minimax-m4",
                "title": "minimax-m4",
                "header": "REGISTRY UPDATE · MULTI-PROVIDER",
                "provider_slug": "unknown",
                "provider_name": "Unattributed",
                "models": [{"id": "concentrate/minimax-m4", "name": "concentrate/minimax-m4"}],
                "links": [],
                "detected_at": "2026-12-04T08:30:00+00:00",
            },
            {
                "id": "lmarena-minimax-m4",
                "scanner": "lmarena",
                "title": "minimax-m4",
                "header": "LMARENA · LIVE",
                "provider_slug": "unknown",
                "provider_name": "Unknown",
                "models": [{"id": "minimax-m4", "name": "MiniMax-M4"}],
                "links": [],
                "detected_at": "2026-12-04T08:32:00+00:00",
            },
            {
                "id": "hf-nvidia-minimax-h3",
                "scanner": "huggingface",
                "title": "MiniMax-H3-FP8",
                "header": "HUGGING FACE · NVIDIA",
                "provider_slug": "nvidia",
                "provider_name": "NVIDIA",
                "models": [{"id": "nvidia/MiniMax-H3-FP8", "name": "MiniMax-H3-FP8"}],
                "links": [],
                "detected_at": "2026-12-04T08:35:00+00:00",
            },
        ]
        stories = {s["id"]: s for s in build_stories(cards, now=datetime(2026, 12, 5, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))}
        self.assertEqual(stories["story-minimax-m-4"]["provider_slug"], "minimax")
        self.assertEqual(stories["story-minimax-m-4"]["provider_name"], "MiniMax")
        self.assertEqual(stories["story-minimax-h-3"]["provider_slug"], "minimax")
        self.assertEqual(stories["story-minimax-h-3"]["provider_name"], "MiniMax")

    def test_hf_repo_public_since_catches_variant_suffix_repos(self) -> None:
        from tracker import scanners as sc_mod

        def fake_get_json(url, timeout=8, **kwargs):
            if "/api/models/moonshotai/Kimi-Linear-48B-A3B" in url:
                raise RuntimeError("HTTP 404")
            if "author=moonshotai" in url and "Kimi-Linear-48B-A3B" in url:
                return [
                    {"id": "moonshotai/Kimi-Linear-48B-A3B-Instruct", "createdAt": "2025-10-30T12:37:31.000Z"},
                    {"id": "moonshotai/Kimi-Linear-48B-A3B-Base", "createdAt": "2025-10-30T12:39:14.000Z"},
                ]
            return []

        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            self.assertTrue(sc_mod.HighAlphaLeakChannelsScanner._hf_repo_public_since("moonshotai/Kimi-Linear-48B-A3B", days=30))
            self.assertFalse(sc_mod.HighAlphaLeakChannelsScanner._hf_repo_public_since("moonshotai/Kimi-K9-Future", days=30))

    def test_release_story_updated_at_tracks_latest_non_registry_drop_and_ignores_reseller_bumps(self) -> None:
        from datetime import datetime, timezone

        now = datetime(2026, 12, 4, 15, 0, tzinfo=timezone.utc)
        cards = [
            {
                "id": "intel-qwen4-max-old",
                "scanner": "models-dev-api",
                "intelligence": True,
                "registry_update": True,
                "family": "qwen4-max",
                "title": "qwen4-max",
                "header": "REGISTRY UPDATE · QWEN",
                "provider_slug": "qwen",
                "provider_name": "Qwen",
                "models": [{"id": "kilo/qwen/qwen4-max", "name": "Qwen4 Max", "released_on": "2026-11-16"}],
                "links": [{"label": "models.dev", "url": "https://models.dev/api.json"}],
                "detected_at": "2026-11-21T00:23:46+00:00",
            },
            {
                "id": "openrouter-model-qwen_qwen4-35b-a3b",
                "scanner": "openrouter",
                "title": "Qwen: Qwen4 35B A3B",
                "header": "OPENROUTER LIVE REGISTRY · QWEN",
                "provider_slug": "qwen",
                "provider_name": "Qwen",
                "models": [{"id": "qwen/qwen4-35b-a3b", "name": "Qwen4 35B A3B", "released_on": "2026-12-03"}],
                "links": [{"label": "OpenRouter", "url": "https://openrouter.ai/qwen/qwen4-35b-a3b"}],
                "detected_at": "2026-12-04T14:12:57+00:00",
            },
            {
                "id": "intel-qwen4-reseller-bump",
                "scanner": "models-dev-git",
                "intelligence": True,
                "registry_update": True,
                "family": "qwen4-35b-a3b",
                "title": "qwen4-35b-a3b",
                "header": "REGISTRY UPDATE · MULTI-PROVIDER",
                "provider_slug": "unknown",
                "provider_name": "Unattributed",
                "models": [{"id": "kilo/qwen/qwen4-35b-a3b", "name": "kilo/qwen/qwen4-35b-a3b", "released_on": "2026-12-03"}],
                "links": [{"label": "models.dev", "url": "https://github.com/anomalyco/models.dev"}],
                "detected_at": "2026-12-04T14:55:00+00:00",
            },
        ]
        stories = build_stories(cards, now=now, pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        qwen_story = stories[0]
        # Routine models-dev-git bump at 14:55 must NOT overwrite the real OpenRouter drop at 14:12:57
        self.assertEqual(qwen_story["updated_at"], "2026-12-04T14:12:57+00:00")
        embed = build_story_embed(qwen_story)
        self.assertIn("`OpenRouter`", embed["description"])
        self.assertIn(str(int(datetime(2026, 12, 4, 14, 12, 57, tzinfo=timezone.utc).timestamp())), embed["description"])

    def test_design_arena_scanner_bootstraps_detects_new_stealth_and_codename_reveals(self) -> None:
        from tracker import scanners as sc_mod

        base_models = {
            f"existing-model-{i}": {
                "id": f"existing-model-{i}",
                "displayName": f"Existing Model {i}",
                "provider": "openai",
                "active": True,
                "openSource": False,
                "inputModalities": ["text"],
                "arenas": {"models": ["website"]},
            }
            for i in range(25)
        }
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        # 1. Bootstrap silently captures baseline with 0 alert cards
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": {}}):
            cards1, ch1 = scanner._scan_design_arena(baselines)
        self.assertTrue(ch1)
        self.assertEqual(cards1, [])
        self.assertEqual(len(baselines["design_arena_models"]), 25)
        self.assertEqual(scanner.source_health["design-arena"]["status"], "ok")

        # 2. Brand-new stealth codename appears
        step2_models = dict(base_models)
        step2_models["solstice"] = {
            "id": "solstice",
            "displayName": "solstice",
            "provider": "anthropic",
            "active": True,
            "openSource": False,
            "inputModalities": ["text", "image"],
            "arenas": {"models": ["website", "gamedev"]},
        }
        with patch.object(sc_mod, "_http_get_json", return_value={"models": step2_models, "providers": {}}):
            cards2, ch2 = scanner._scan_design_arena(baselines)
        self.assertTrue(ch2)
        self.assertEqual(len(cards2), 1)
        self.assertEqual(cards2[0]["scanner"], "design-arena")
        self.assertEqual(cards2[0]["provider_slug"], "anthropic")
        self.assertEqual(cards2[0]["models"][0]["id"], "solstice")
        self.assertEqual(cards2[0]["input_modalities"], ["text", "image"])

        # 3. Stealth codename gets revealed as a named model
        step3_models = dict(step2_models)
        step3_models["solstice"] = dict(step2_models["solstice"], displayName="Claude 5.5 Sonnet")
        with patch.object(sc_mod, "_http_get_json", return_value={"models": step3_models, "providers": {}}):
            cards3, ch3 = scanner._scan_design_arena(baselines)
        self.assertTrue(ch3)
        self.assertEqual(len(cards3), 1)
        self.assertEqual(cards3[0]["models"][0]["id"], "solstice (Claude 5.5 Sonnet)")
        self.assertEqual(cards3[0]["codenames"], ["solstice"])

        stories = build_stories(cards3, pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["first_source"], "Design Arena")
        self.assertEqual(stories[0]["kind"], "leak")
        self.assertEqual(stories[0]["provider_slug"], "anthropic")

    def test_artificial_analysis_top20_bootstrap_entry_cooldown_and_rendering(self) -> None:
        import io
        import os
        from PIL import Image
        from tracker import scanners as sc_mod

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        # 1. Missing credentials -> disabled, 0 cards
        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": ""}, clear=False):
            c0, ch0 = scanner._scan_artificial_analysis(baselines)
        self.assertEqual(c0, [])
        self.assertFalse(ch0)
        self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "disabled")
        self.assertEqual(scanner.source_health["artificial-analysis"]["reason"], "missing_credentials")

        # Build 20 models with a tie at rank #2 (62.00) -> competition ranks: 1, 2, 2, 4, ...
        scores = [65.0, 62.0, 62.0, 60.0, 59.0, 57.0, 56.0, 55.0, 54.0, 53.0,
                  52.0, 51.0, 50.0, 49.0, 46.0, 45.0, 44.0, 43.0, 42.0, 41.0]
        base_rows = [
            {
                "id": f"uuid-{i}",
                "slug": f"model-{i}",
                "name": f"Model {i}",
                "model_creator": {"name": "OpenAI"},
                "evaluations": {"artificial_analysis_intelligence_index": sc},
            }
            for i, sc in enumerate(scores, start=1)
        ]
        # 2. First scan uses single-request /api/v2/data/llms/models cleanly (0 cards, ok) with tie rank 1, 2, 2, 4
        single_resp = {
            "intelligence_index_version": 5,
            "data": base_rows,
        }

        def fake_fetch_boot(url, timeout=15, extra_headers=None):
            self.assertIn("/api/v2/data/llms/models", url)
            return single_resp

        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-test-key"}, clear=False):
            with patch.object(sc_mod, "_http_get_json", side_effect=fake_fetch_boot):
                c1, ch1 = scanner._scan_artificial_analysis(baselines)
        self.assertTrue(ch1)
        self.assertEqual(c1, [])
        self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "ok")
        top20_bl = baselines["artificial_analysis_top20"]
        self.assertEqual(len(top20_bl), 20)
        self.assertEqual(top20_bl["model-1"]["rank"], 1)
        self.assertEqual(top20_bl["model-2"]["rank"], 2)
        self.assertEqual(top20_bl["model-3"]["rank"], 2)
        self.assertEqual(top20_bl["model-4"]["rank"], 4)

        # 3. Cooldown prevents immediate re-fetch (0 HTTP calls)
        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-test-key"}, clear=False):
            with patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("should not fetch during cooldown")):
                c_cool, ch_cool = scanner._scan_artificial_analysis(baselines)
        self.assertEqual(c_cool, [])
        self.assertFalse(ch_cool)

        # 3b. HTTP 429 rate-limit records failed + persists aa_last_checked backoff so next poll skips cleanly
        import urllib.error
        baselines.pop("aa_last_checked", None)
        err_429 = urllib.error.HTTPError("https://artificialanalysis.ai/api/v2/data/llms/models", 429, "Too Many Requests", {}, None)
        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-test-key"}, clear=False):
            with patch.object(sc_mod, "_http_get_json", side_effect=err_429):
                c_429, ch_429 = scanner._scan_artificial_analysis(baselines)
        self.assertEqual(c_429, [])
        self.assertTrue(ch_429)
        self.assertIn("aa_last_checked", baselines)
        self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "failed")
        self.assertEqual(scanner.source_health["artificial-analysis"]["reason"], "HTTPError (HTTP 429)")
        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-test-key"}, clear=False):
            with patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("should back off after 429")):
                c_after_429, ch_after_429 = scanner._scan_artificial_analysis(baselines)
        self.assertEqual(c_after_429, [])
        self.assertFalse(ch_after_429)

        # 4. MiniMax-M4 enters at #15 (47.00), pushing model-15..model-19 down by 1 (delta=-1)
        baselines.pop("aa_last_checked", None)
        step2_rows = list(base_rows) + [
            {
                "id": "uuid-mm4",
                "slug": "minimax-m4",
                "name": "MiniMax-M4",
                "model_creator": {"name": "MiniMax"},
                "evaluations": {"artificial_analysis_intelligence_index": 47.0},
            }
        ]
        with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-test-key"}, clear=False):
            with patch.object(
                sc_mod,
                "_http_get_json",
                return_value={"intelligence_index_version": 5, "pagination": {"has_more": False}, "data": step2_rows},
            ):
                c2, ch2 = scanner._scan_artificial_analysis(baselines)
        self.assertTrue(ch2)
        self.assertEqual(len(c2), 1)
        card = c2[0]
        self.assertEqual(card["scanner"], "artificial-analysis")
        self.assertEqual(card["provider_slug"], "minimax")
        lb = card["leaderboard_top20"]
        self.assertEqual(len(lb), 20)
        mm_row = next(r for r in lb if r["slug"] == "minimax-m4")
        self.assertEqual(mm_row["rank"], 15)
        self.assertTrue(mm_row["is_new"])
        m15_row = next(r for r in lb if r["slug"] == "model-15")
        self.assertEqual(m15_row["rank"], 16)
        self.assertEqual(m15_row["delta"], -1)
        self.assertFalse(m15_row["is_new"])

        # 5. Story grouping, Discord embed, and 1200x760 PNG rendering
        stories = build_stories(c2, pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["title"], "Artificial Analysis — Intelligence Index v5.0 · Top 20")
        self.assertEqual(len(st["leaderboard_top20"]), 20)

        embed = build_story_embed(st)
        self.assertIn("Artificial Analysis — Intelligence Index v5.0 · Top 20", embed["title"])
        self.assertIn("NEW ENTRY", embed["description"])
        self.assertIn("artificialanalysis.ai", embed["description"])
        self.assertIn("47.00", embed["description"])

        png = render_alert_card_png(st)
        self.assertIsNotNone(png)
        img = Image.open(io.BytesIO(png))
        self.assertEqual(img.size, (1200, 760))

    def test_mixed_leak_and_registry_update_never_poisons_event_label_and_alerted_cards_survive_novelty(self) -> None:
        from tracker import novelty

        # Test A: Mixed leak + later models-dev-git Registry update must preserve kind=='leak' and event_label==''
        cards = [
            {
                "id": "ag-gemini-4-live-diff",
                "scanner": "antigravity",
                "title": "Gemini 4 Live",
                "header": "ANTIGRAVITY DESKTOP DIFF · GOOGLE",
                "provider_slug": "google",
                "provider_name": "GOOGLE",
                "models": [{"id": "gemini-4-live", "name": "Gemini 4 Live"}],
                "links": [],
                "detected_at": "2026-12-02T17:00:00+00:00",
            },
            {
                "id": "intel-gemini-4-live-reg",
                "scanner": "models-dev-git",
                "intelligence": True,
                "registry_update": True,
                "family": "gemini-4-live",
                "event_label": "Registry update",
                "title": "gemini-4-live",
                "header": "REGISTRY UPDATE · MULTI-PROVIDER",
                "provider_slug": "unknown",
                "provider_name": "Unattributed",
                "models": [{"id": "gemini-4-live", "name": "gemini-4-live", "registry_update": True}],
                "links": [],
                "detected_at": "2026-12-03T12:00:00+00:00",
            },
        ]
        stories = build_stories(cards, now=datetime(2026, 12, 4, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["kind"], "leak")
        self.assertFalse(stories[0]["intelligence_only"])
        self.assertEqual(stories[0]["event_label"], "")

        # Test B: novelty.apply preserves cards that already alerted Discord even when models.dev later backdates them
        catalog = novelty.ReleasedCatalog({"claude-mythos-5-1": "2026-11-15"})
        alerted_card = {
            "id": "openrouter-model-anthropic_claude-mythos-5.1",
            "scanner": "openrouter",
            "title": "Anthropic: Claude Mythos 5.1",
            "models": [{"id": "anthropic/claude-mythos-5.1", "name": "Claude Mythos 5.1"}],
            "detected_at": "2026-12-04T19:50:14+00:00",
            "discord_alerted_at": "2026-12-04T19:53:38+00:00",
        }
        unalerted_old_card = {
            "id": "openrouter-model-old",
            "scanner": "openrouter",
            "title": "Anthropic: Claude Mythos 5.1",
            "models": [{"id": "anthropic/claude-mythos-5.1", "name": "Claude Mythos 5.1"}],
            "detected_at": "2026-12-04T19:50:14+00:00",
        }
        kept = novelty.apply([alerted_card, unalerted_old_card], catalog)
        self.assertEqual([c["id"] for c in kept], ["openrouter-model-anthropic_claude-mythos-5.1"])


if __name__ == "__main__":
    unittest.main()
