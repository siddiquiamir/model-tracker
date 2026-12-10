from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import patch

from tracker.card_renderer import resolve_card_headline
from tracker.scanners import HighAlphaLeakChannelsScanner


_STD_CAPS = [
    "access",
    "reasoning.low.access",
    "reasoning.medium.access",
    "reasoning.high.access",
    "reasoning.xhigh.access",
    "reasoning.max.access",
    "reasoning.ultra.access",
    "speed.fast.access",
    "speed.ultrafast.access",
]


def _make_statsig_html(
    version: int,
    model_caps: dict[str, list[str]],
    include_generics: bool = True,
) -> str:
    entries = []
    if include_generics:
        entries.extend(
            [
                {"permission": "chatgpt.workspace.model.early-access"},
                {"permission": "chatgpt.workspace.model.pro.access"},
                {"permission": "chatgpt.workspace.model.reasoning.access"},
            ]
        )
    for model_id, caps in model_caps.items():
        for cap in caps:
            entries.append(
                {
                    "permission": f"chatgpt.workspace.model.{model_id}.{cap}",
                    "default_enable": True,
                }
            )
    payload = {
        "3583985244": {
            "name": "3583985244",
            "rule_id": "default",
            "secondary_exposures": [],
            "version": version,
            "id_type": "workspace_id",
            "value": {"permissions": entries},
        }
    }
    escaped = json.dumps(payload).replace('"', '\\"')
    return f"<html><script>window.__STATSIG__=\"{escaped}\";</script></html>"


class TestChatGptWorkspaceScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = HighAlphaLeakChannelsScanner()

    def test_parse_workspace_permissions_extracts_models_caps_and_version(self) -> None:
        html = _make_statsig_html(
            131,
            {
                "gpt-6.2-astra": list(_STD_CAPS),
                "gpt-6.2-sol": list(_STD_CAPS),
                "gpt-6.3-astra": [*_STD_CAPS, "reasoning.persistent.access"],
            },
            include_generics=True,
        )
        parsed = self.scanner._parse_chatgpt_workspace_permissions(html)

        self.assertEqual(parsed["config_version"], 131)
        models = parsed["models"]
        self.assertNotIn("early-access", models)
        self.assertNotIn("pro", models)
        self.assertNotIn("reasoning", models)
        self.assertEqual(len(models["gpt-6.2-astra"]), 9)
        self.assertEqual(len(models["gpt-6.2-sol"]), 9)
        self.assertEqual(len(models["gpt-6.3-astra"]), 10)
        self.assertIn("reasoning.persistent.access", models["gpt-6.3-astra"])

    def test_first_run_seeds_baseline_without_alert_storm(self) -> None:
        base_models = {
            "GPT-4.1": ["access"],
            "o3": ["access"],
            "gpt-6-astra": list(_STD_CAPS),
            "gpt-6-sol": list(_STD_CAPS),
            "gpt-6.2-astra": list(_STD_CAPS),
            "gpt-6.2-sol": list(_STD_CAPS),
        }
        html = _make_statsig_html(125, base_models)
        baselines: dict = {}

        with patch("tracker.scanners._http_get_text", return_value=html):
            cards, changed = self.scanner._scan_chatgpt_workspace_registry(baselines)

        self.assertTrue(changed)
        self.assertEqual(cards, [])
        state = baselines["chatgpt_workspace_registry"]
        self.assertEqual(state["config_version"], 125)
        self.assertIn("gpt-6.2-astra", state["seen_models"])
        self.assertIn("reasoning.ultra.access", state["seen_capabilities"])
        self.assertEqual(state["recent_additions"], {})

    def test_new_model_and_new_capability_tier_alert(self) -> None:
        base_models = {
            "GPT-4.1": ["access"],
            "o3": ["access"],
            "gpt-6-astra": list(_STD_CAPS),
            "gpt-6-sol": list(_STD_CAPS),
            "gpt-6.2-astra": list(_STD_CAPS),
            "gpt-6.2-sol": list(_STD_CAPS),
        }
        baselines: dict = {}
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(125, base_models)):
            self.scanner._scan_chatgpt_workspace_registry(baselines)

        staged_models = dict(base_models)
        staged_models["gpt-6.3-astra"] = [*_STD_CAPS, "reasoning.persistent.access"]
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(131, staged_models)):
            cards, changed = self.scanner._scan_chatgpt_workspace_registry(baselines)

        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertEqual(card["scanner"], "chatgpt-workspace")
        self.assertEqual(resolve_card_headline(card), "New OpenAI Model ID")
        self.assertEqual([m["id"] for m in card["models"]], ["gpt-6.3-astra"])
        notes_joined = " | ".join(card["extra_notes"])
        self.assertIn("reasoning.persistent.access", notes_joined)
        self.assertIn("v131", notes_joined)
        self.assertIn("gpt-6.3-astra", baselines["chatgpt_workspace_registry"]["recent_additions"])

        # Subsequent capability tier added directly on an existing model emits New OpenAI Capability
        cap_models = dict(staged_models)
        cap_models["gpt-6.2-astra"] = [*_STD_CAPS, "speed.hyper.access"]
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(135, cap_models)):
            cap_cards, cap_changed = self.scanner._scan_chatgpt_workspace_registry(baselines)

        self.assertTrue(cap_changed)
        self.assertEqual(len(cap_cards), 1)
        self.assertEqual(resolve_card_headline(cap_cards[0]), "New OpenAI Capability")
        self.assertEqual([m["id"] for m in cap_cards[0]["models"]], ["gpt-6.2-astra.speed.hyper.access"])

    def test_scrub_of_recently_staged_model_alerts_while_old_model_removal_is_silent(self) -> None:
        base_models = {
            "GPT-4.1": ["access"],
            "GPT-4.5": ["access"],
            "o3": ["access"],
            "o4-mini": ["access"],
            "gpt-5.6-sol": list(_STD_CAPS),
            "gpt-5.6-luna": list(_STD_CAPS[:-1]),
            "gpt-6-astra": list(_STD_CAPS),
            "gpt-6-sol": list(_STD_CAPS),
            "gpt-6.1-terra": list(_STD_CAPS),
            "gpt-6.2-astra": list(_STD_CAPS),
            "gpt-6.2-sol": list(_STD_CAPS),
        }
        baselines: dict = {}
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(125, base_models)):
            self.scanner._scan_chatgpt_workspace_registry(baselines)

        staged = dict(base_models)
        staged["gpt-6.3-astra"] = [*_STD_CAPS, "reasoning.persistent.access"]
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(131, staged)):
            cards1, _ = self.scanner._scan_chatgpt_workspace_registry(baselines)
        self.assertEqual(len(cards1), 1)

        # Scrub gpt-6.3-astra (recently staged) AND remove old GPT-4.1 (>= 10 remaining models)
        after_scrub = {k: v for k, v in base_models.items() if k != "GPT-4.1"}
        self.assertGreaterEqual(len(after_scrub), 10)
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(141, after_scrub)):
            cards2, changed2 = self.scanner._scan_chatgpt_workspace_registry(baselines)

        self.assertTrue(changed2)
        self.assertEqual(len(cards2), 1)
        scrub_card = cards2[0]
        self.assertEqual(resolve_card_headline(scrub_card), "OpenAI Model Scrubbed")
        self.assertEqual([m["id"] for m in scrub_card["models"]], ["gpt-6.3-astra"])
        self.assertIn("v131 -> v141", " | ".join(scrub_card["extra_notes"]))

        # Repeat identical scrub state must emit 0 alerts
        with patch("tracker.scanners._http_get_text", return_value=_make_statsig_html(141, after_scrub)):
            cards3, _ = self.scanner._scan_chatgpt_workspace_registry(baselines)
        self.assertEqual(cards3, [])

    def test_partial_or_blocked_html_preserves_baseline(self) -> None:
        seed = {
            "chatgpt_workspace_registry": {
                "config_version": 141,
                "total_keys": 111,
                "models": {"gpt-6.2-astra": list(_STD_CAPS)},
                "seen_models": ["gpt-6.2-astra"],
                "seen_capabilities": list(_STD_CAPS),
                "recent_additions": {"gpt-6.3-astra": {"id": "gpt-6.3-astra", "added_at": datetime.now(timezone.utc).isoformat()}},
                "last_checked": "2026-12-10T01:00:00+00:00",
            }
        }
        snapshot_before = json.loads(json.dumps(seed))

        with patch("tracker.scanners._http_get_text", return_value="<html>blocked challenge</html>"):
            cards, changed = self.scanner._scan_chatgpt_workspace_registry(seed)

        self.assertFalse(changed)
        self.assertEqual(cards, [])
        self.assertEqual(seed, snapshot_before)

    def test_fast_only_respects_poll_cooldown(self) -> None:
        recent_iso = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        baselines = {
            "chatgpt_workspace_registry": {
                "config_version": 141,
                "seen_models": ["gpt-6.2-astra"],
                "seen_capabilities": list(_STD_CAPS),
                "last_checked": recent_iso,
            }
        }
        with patch("tracker.scanners._http_get_text", side_effect=AssertionError("should not fetch during cooldown")):
            cards, changed = self.scanner._scan_chatgpt_workspace_registry(baselines, fast_only=True)

        self.assertFalse(changed)
        self.assertEqual(cards, [])


if __name__ == "__main__":
    unittest.main()
