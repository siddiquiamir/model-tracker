from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import unittest
from unittest.mock import patch

from PIL import Image

from tracker import scanners as sc_mod
from tracker.card_renderer import render_alert_card_png, resolve_card_headline
from tracker.cli_insights import summarize_cli_insights
from tracker.engine import _is_retired_card
from tracker.extractor import extract_models_from_bytes
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.scanners import HighAlphaLeakChannelsScanner, verify_positive_control
from tracker.stories import build_stories


def _make_base_design_arena_models(count: int = 22) -> dict:
    return {
        f"existing-model-{i}": {
            "id": f"existing-model-{i}",
            "displayName": f"Existing Model {i}",
            "provider": "openai",
            "active": True,
            "openSource": False,
            "inputModalities": ["text"],
            "arenas": {"models": ["website"]},
        }
        for i in range(count)
    }


def _make_chatgpt_statsig_html(version: int, models_map: dict[str, list[str]]) -> str:
    entries = []
    for mid, caps in models_map.items():
        for cap in caps:
            entries.append({"permission": f"chatgpt.workspace.model.{mid}.{cap}", "default_enable": True})
    payload = {"3583985244": {"version": version, "value": {"permissions": entries}}}
    escaped = json.dumps(payload).replace('"', '\\"')
    return f'<html><script>window.__STATSIG__="{escaped}";</script></html>'


class TestPositiveControls(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = HighAlphaLeakChannelsScanner()

    def test_verify_positive_control_thresholds(self) -> None:
        self.assertEqual(verify_positive_control({"a"}, set()), (True, "bootstrap"))
        ok, reason = verify_positive_control({"GPT-6.2-Astra", "o3"}, {"gpt-6.2-astra", "o3", "gpt-6.2-sol"})
        self.assertTrue(ok)
        self.assertEqual(reason, "ok:2/3")

        ok_low, reason_low = verify_positive_control({"bogus-1"}, {"a1", "a2", "a3", "a4"})
        self.assertFalse(ok_low)
        self.assertEqual(reason_low, "positive_control_failed:0/4")

    def test_chatgpt_workspace_blind_response_preserves_baseline_and_blocks_scrub(self) -> None:
        seed_models = {
            "gpt-6-astra": ["access"],
            "gpt-6-sol": ["access"],
            "gpt-6.2-astra": ["access"],
            "gpt-6.2-sol": ["access"],
            "o3": ["access"],
            "o4-mini": ["access"],
        }
        baselines = {
            "chatgpt_workspace_registry": {
                "config_version": 131,
                "total_keys": 6,
                "models": seed_models,
                "seen_models": sorted(seed_models.keys()),
                "seen_capabilities": ["access"],
                "recent_additions": {
                    "gpt-6.3-astra": {
                        "id": "gpt-6.3-astra",
                        "added_at": datetime.now(timezone.utc).isoformat(),
                        "perm_count": 10,
                    }
                },
                "last_checked": "2026-12-10T01:00:00+00:00",
            }
        }
        snapshot = json.loads(json.dumps(baselines))

        bogus_html = _make_chatgpt_statsig_html(999, {f"bogus-model-{i}": ["access"] for i in range(6)})
        with patch.object(sc_mod, "_http_get_text", return_value=bogus_html):
            cards, changed = self.scanner._scan_chatgpt_workspace_registry(baselines)

        self.assertFalse(changed)
        self.assertEqual(cards, [])
        self.assertEqual(baselines, snapshot)
        self.assertEqual(self.scanner.source_health["chatgpt-workspace"]["status"], "blind")
        self.assertIn("positive_control_failed", self.scanner.source_health["chatgpt-workspace"]["reason"])

    def test_design_arena_blind_response_preserves_baseline(self) -> None:
        base_models = _make_base_design_arena_models(22)
        baselines: dict = {}
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": {}}):
            self.scanner._scan_design_arena(baselines)

        snapshot = json.loads(json.dumps(baselines))
        unrelated_models = {
            f"unrelated-model-{i}": {
                "id": f"unrelated-model-{i}",
                "displayName": f"Unrelated {i}",
                "provider": "openai",
                "active": True,
            }
            for i in range(25)
        }
        with patch.object(sc_mod, "_http_get_json", return_value={"models": unrelated_models, "providers": {}}):
            cards, changed = self.scanner._scan_design_arena(baselines)

        self.assertFalse(changed)
        self.assertEqual(cards, [])
        self.assertEqual(baselines, snapshot)
        self.assertEqual(self.scanner.source_health["design-arena"]["status"], "blind")


class TestDesignArenaStealthSlots(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = HighAlphaLeakChannelsScanner()

    def test_private_slot_lifecycle_date_hint_reveal_and_correlation(self) -> None:
        base_models = _make_base_design_arena_models(22)
        base_models["openai-prod"] = {
            "id": "openai-prod",
            "displayName": "OpenAI Prod",
            "provider": "openai",
            "active": True,
        }
        base_providers = {
            "openai": {"displayName": "OpenAI", "logoName": "openai.png"},
            "prism": {"displayName": "Prism", "logoName": "private.png"},
            "obsidian": {"displayName": "Obsidian", "logoName": "private.png"},
        }
        baselines: dict = {}

        # 1. Bootstrap silently captures both models and private.png slots
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": base_providers}):
            cards1, ch1 = self.scanner._scan_design_arena(baselines)
        self.assertTrue(ch1)
        self.assertEqual(cards1, [])
        self.assertEqual(set(baselines["design_arena_private_slots"].keys()), {"prism", "obsidian"})

        # 2. Empty providers field in a degraded response must NOT delete private slot baseline
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": {}}):
            cards_empty, ch_empty = self.scanner._scan_design_arena(baselines)
        self.assertFalse(ch_empty)
        self.assertEqual(cards_empty, [])
        self.assertEqual(set(baselines["design_arena_private_slots"].keys()), {"prism", "obsidian"})

        # 3. Unbacked private.png slot with MMDD date suffix triggers Stealth Slot alert + date hint
        step3_providers = dict(base_providers)
        step3_providers["lithium-1015"] = {"displayName": "Lithium 1015", "logoName": "private.png"}
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": step3_providers}):
            cards3, ch3 = self.scanner._scan_design_arena(baselines)
        self.assertTrue(ch3)
        self.assertEqual(len(cards3), 1)
        slot_card = cards3[0]
        self.assertTrue(slot_card["id"].startswith("design-arena-slot-"))
        self.assertEqual(resolve_card_headline(slot_card), "New Design Arena Stealth Slot")
        self.assertIn("lithium-1015", slot_card["codenames"])
        self.assertIn("Date hint (lithium-1015): 10-15", " | ".join(slot_card["card_notes"]))

        # 4. Private slot logo switches to non-private logo -> emits Slot Reveal card
        step4_providers = dict(step3_providers)
        step4_providers["obsidian"] = {"displayName": "OpenAI", "logoName": "openai.png"}
        with patch.object(sc_mod, "_http_get_json", return_value={"models": base_models, "providers": step4_providers}):
            cards4, ch4 = self.scanner._scan_design_arena(baselines)
        self.assertTrue(ch4)
        self.assertEqual(len(cards4), 1)
        reveal_card = cards4[0]
        self.assertTrue(reveal_card["id"].startswith("design-arena-slot-reveal-"))
        self.assertEqual(reveal_card["title"], "obsidian (OpenAI)")
        self.assertEqual(reveal_card["provider_slug"], "openai")
        self.assertIn("openai.png", " | ".join(reveal_card["card_notes"]))

        # 5. Removing prism slot in the same poll a new model arrives annotates that model card
        step5_providers = {k: v for k, v in step4_providers.items() if k != "prism"}
        step5_models = dict(base_models)
        step5_models["gpt-6.3-preview"] = {
            "id": "gpt-6.3-preview",
            "displayName": "GPT-6.3 Preview",
            "provider": "openai",
            "active": True,
        }
        with patch.object(sc_mod, "_http_get_json", return_value={"models": step5_models, "providers": step5_providers}):
            cards5, ch5 = self.scanner._scan_design_arena(baselines)
        self.assertTrue(ch5)
        self.assertEqual(len(cards5), 1)
        corr_card = cards5[0]
        self.assertIn("Correlated removed stealth slot(s): prism", corr_card["card_notes"])
        self.assertIn("prism", corr_card["codenames"])

        # Ensure new cards convert into stories and PNGs without errors
        stories = build_stories(
            [slot_card, reveal_card],
            catalog=ReleasedCatalog({}, set()),
            pricing_catalog=PricingCatalog({}),
            now=datetime.now(timezone.utc),
        )
        self.assertGreaterEqual(len(stories), 1)
        for st in stories:
            png = render_alert_card_png(st)
            self.assertIsNotNone(png)
            assert png is not None
            im = Image.open(io.BytesIO(png))
            self.assertEqual(im.width, 1200)


class TestGeminiTeamsAndRemotePluginFixes(unittest.TestCase):
    def test_ws_gemini_teams_tiers_filtered_while_real_models_kept(self) -> None:
        fp_only = extract_models_from_bytes(b"ws-gemini-teams-standard-tier\x00ws-gemini-teams-premium-tier\x00")
        self.assertEqual(fp_only, set())

        glued_fp = extract_models_from_bytes(b"gemini-pluginits\x00gemini-cliabc\x00")
        self.assertEqual(glued_fp, set())

        real_only = extract_models_from_bytes(b"gemini-4-carbon\x00")
        self.assertEqual(real_only, {"gemini-4-carbon"})

    def test_gemini_teams_cards_retired(self) -> None:
        self.assertTrue(_is_retired_card({"id": "ag-2.39.0-1.0.20261210010714__Insiders_-gemini-teams"}))
        self.assertTrue(_is_retired_card({"id": "ag-cli-1.5.27-1.5.28-gemini-pluginits"}))
        self.assertTrue(_is_retired_card({"id": "ag-custom-build-gemini-teams"}))
        self.assertFalse(_is_retired_card({"id": "ag-2.39.0-gemini-4-carbon"}))

    def test_remoteplugin_classified_as_remote_plugin_auth_and_sessions(self) -> None:
        insights = summarize_cli_insights(
            tool_name="Antigravity Insiders",
            old_ver="2.39.0",
            new_ver="1.0.20261210010714",
            raw_bullets=[
                "Added GetRemotePluginAccessToken and ValidateRemotePluginSession RPCs for remoteplugin session auth.",
                "Added /plugin install userplugin flow for Git plugins.",
            ],
            max_items=4,
            use_llm=False,
        )
        topics = {item["text"]: item["topic"] for item in insights}
        remote_topic = next(t for txt, t in topics.items() if "GetRemotePluginAccessToken" in txt)
        git_topic = next(t for txt, t in topics.items() if "userplugin" in txt)
        self.assertEqual(remote_topic, "Remote Plugin Auth & Sessions")
        self.assertEqual(git_topic, "Git Plugin Installs")


if __name__ == "__main__":
    unittest.main()
