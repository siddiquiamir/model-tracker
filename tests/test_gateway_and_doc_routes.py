"""Tests for zai.is gateway scanner, expanded ByteDance/Sand AI/Google media extraction, and doc-route probes."""

import unittest
from unittest.mock import patch

from tracker.extractor import (
    clean_go_model_id,
    extract_models_from_bytes,
    extract_models_from_text,
    humanize_model_id,
    infer_provider,
)
from tracker.scanners import (
    DocsAndGlobalRegistryScanner,
    HuggingFaceOpenSourceScanner,
    KimiCodeAndRouterScanner,
)


class TestExpandedModelExtraction(unittest.TestCase):
    def test_bytedance_sandai_and_google_media_extract_from_bytes_and_text(self) -> None:
        samples = [
            "seedance-2-5-flash",
            "seedance-2-5-spicy",
            "seedream-5-5",
            "magi-2",
            "lyria-3.5",
            "veo-3.1",
            "gemini-omni-1.2-flash",
            "gemini-3.8-live-extended-thinking",
            "gemini-3.8-flash-tts",
            "gemini-3.5-transcribe-live",
            "gpt-image-2.6-sunburst",
            "gpt-image-2.6-flare",
            "muse-ember-1.1",
        ]
        blob = "\n".join(f'"{s}"' for s in samples)
        found_text = extract_models_from_text(blob)
        found_bytes = extract_models_from_bytes(blob.encode("utf-8"))
        for mid in samples:
            self.assertIn(mid, found_text, f"{mid} missing from extract_models_from_text")
            self.assertIn(mid, found_bytes, f"{mid} missing from extract_models_from_bytes")

    def test_muse_doc_anchor_slugs_rejected_without_nameerror(self) -> None:
        self.assertEqual(clean_go_model_id("muse-ember-1-1-free-week"), "")
        self.assertEqual(clean_go_model_id("muse-ember-1.1"), "muse-ember-1.1")
        found = extract_models_from_text("muse-ember-1.1 muse-ember-1-1-free-week muse-pricing")
        self.assertIn("muse-ember-1.1", found)
        self.assertNotIn("muse-ember-1-1-free-week", found)

    def test_provider_and_humanize_for_new_labs(self) -> None:
        self.assertEqual(infer_provider("seedance-2-5-flash")["slug"], "bytedance")
        self.assertEqual(infer_provider("seedream-5-5")["slug"], "bytedance")
        self.assertEqual(infer_provider("magi-2")["slug"], "sandai")
        self.assertEqual(infer_provider("pixverse-v5")["slug"], "pixverse")
        self.assertEqual(infer_provider("vidu-q2")["slug"], "vidu")
        self.assertEqual(humanize_model_id("magi-2"), "MAGI 2")
        self.assertEqual(humanize_model_id("seedance-2-5-flash"), "Seedance 2 5 Flash")
        self.assertTrue(any(org == "sand-ai" for org, *_ in HuggingFaceOpenSourceScanner.WATCHED_ORGS))


class TestZaiGatewayScanner(unittest.TestCase):
    def _sample_payload(self, extra_models=None):
        base = [
            {
                "model_name": f"gemini-4-sample-{i}",
                "display_name": f"Gemini 4 Sample {i}",
                "vendor_id": 3,
                "supported_endpoint_types": ["gemini"],
                "capabilities": {"context_window": 1048576, "input_modalities": ["text"], "output_modalities": ["text"]},
            }
            for i in range(10)
        ]
        if extra_models:
            base.extend(extra_models)
        return {
            "success": True,
            "vendors": [
                {"id": 1, "name": "ByteDance"},
                {"id": 3, "name": "Google"},
                {"id": 15, "name": "Sand AI"},
            ],
            "data": base,
        }

    def test_first_run_seeds_silently_and_second_run_emits_new_model(self) -> None:
        scanner = KimiCodeAndRouterScanner()
        baselines = {}

        with patch("tracker.scanners._http_get_json", return_value=self._sample_payload()):
            first_cards = scanner._scan_zai_gateway(baselines, "2026-12-08T16:00:00+00:00")
        self.assertEqual(first_cards, [])
        self.assertEqual(len(baselines["zai_gateway_models"]), 10)

        new_entry = {
            "model_name": "seedance-3-0-pro",
            "display_name": "Seedance 3.0 Pro",
            "vendor_id": 1,
            "supported_endpoint_types": ["openai-video"],
            "capabilities": {
                "context_window": 128000,
                "input_modalities": ["text", "image"],
                "output_modalities": ["video", "audio"],
            },
        }
        with patch("tracker.scanners._http_get_json", return_value=self._sample_payload([new_entry])):
            second_cards = scanner._scan_zai_gateway(baselines, "2026-12-08T16:05:00+00:00")

        self.assertEqual(len(second_cards), 1)
        card = second_cards[0]
        self.assertEqual(card["scanner"], "zai-gateway")
        self.assertEqual(card["provider_slug"], "bytedance")
        self.assertEqual(card["provider_name"], "BYTEDANCE")
        self.assertEqual(card["title"], "Seedance 3.0 Pro")
        self.assertEqual(card["output_modalities"], ["video", "audio"])
        self.assertEqual(card["context_length"], 128000)
        self.assertIn("seedance-3-0-pro", card["evidence_diff"])


class TestDocsRouteProbes(unittest.TestCase):
    def test_google_xai_anthropic_and_openai_routes_detect_new_slugs(self) -> None:
        scanner = DocsAndGlobalRegistryScanner()
        fake_baselines = {
            "models_dev": ["openai/gpt-6"],
            "models_dev_canonical": ["gpt-6"],
            "litellm_keys": [],
            "google_aistudio_model_routes": ["gemini-4-neon"],
            "xai_grok_llms_routes": ["grok-4-7"],
            "anthropic_llms_model_routes": ["claude-fable-5-2"],
            "openai_sitemap_routes": ["introducing-gpt-6-2"],
        }

        def fake_get_text(url: str, timeout: int = 12):
            if url == "https://aistudio.google.com/llms.txt":
                return (
                    "- https://aistudio.google.com/docs/models/gemini-4-neon.md\n"
                    "- https://aistudio.google.com/docs/models/gemini-nano-banana-3.md\n"
                    "- https://aistudio.google.com/docs/models/lyria-3.5.md\n"
                )
            if url == "https://docs.grok.com/llms.txt":
                return (
                    "- https://docs.grok.com/build/agents-window/help/models-and-usage/grok-4-7.md\n"
                    "- https://docs.grok.com/build/agents-window/help/models-and-usage/grok-5-0.md\n"
                )
            if url == "https://platform.claude.com/llms.txt":
                return "- /docs/en/models/fable-5-2/overview.md\n"
            if url == "https://platform.claude.com/sitemap.xml":
                return "<url><loc>https://platform.claude.com/docs/en/models/mythos-5-3/whats-new-mythos-5-3</loc></url>"
            if url == "https://openai.com/sitemap.xml/release/":
                return (
                    "<url><loc>https://openai.com/index/introducing-gpt-6-2/</loc></url>"
                    "<url><loc>https://openai.com/index/introducing-gpt-image-2-6/</loc></url>"
                )
            if url == "https://openai.com/sitemap.xml/publication/":
                return "<url><loc>https://openai.com/index/gpt-marigold-preview/</loc></url>"
            raise RuntimeError("unmocked")

        with (
            patch("tracker.scanners._load_baselines", return_value=fake_baselines),
            patch("tracker.scanners._save_baselines"),
            patch("tracker.scanners._http_get_json", side_effect=RuntimeError("skip")),
            patch("tracker.scanners._http_get_text", side_effect=fake_get_text),
        ):
            cards = scanner.scan()

        by_key = {c["id"].rsplit("-", 1)[0]: c for c in cards}
        self.assertIn("pre-release-google_aistudio_model_routes", by_key)
        g_ids = {m["id"] for m in by_key["pre-release-google_aistudio_model_routes"]["models"]}
        self.assertEqual(g_ids, {"gemini-nano-banana-3", "lyria-3.5"})

        self.assertIn("pre-release-xai_grok_llms_routes", by_key)
        x_ids = {m["id"] for m in by_key["pre-release-xai_grok_llms_routes"]["models"]}
        self.assertEqual(x_ids, {"grok-5-0"})

        self.assertIn("pre-release-anthropic_llms_model_routes", by_key)
        a_ids = {m["id"] for m in by_key["pre-release-anthropic_llms_model_routes"]["models"]}
        self.assertEqual(a_ids, {"claude-mythos-5-3"})

        self.assertIn("pre-release-openai_sitemap_routes", by_key)
        o_ids = {m["id"] for m in by_key["pre-release-openai_sitemap_routes"]["models"]}
        self.assertEqual(o_ids, {"gpt-marigold-preview", "introducing-gpt-image-2-6"})


if __name__ == "__main__":
    unittest.main()
