"""Unit tests for Multi-CLI Insights extraction, story aggregation, Discord embeds, and PNG card rendering."""

from __future__ import annotations

import io
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

from tracker.card_renderer import render_alert_card_png
from tracker.cli_insights import (
    build_cli_insights_card,
    extract_agy_embedded_changelog,
    extract_markdown_changelog_sections,
    summarize_cli_insights,
)
from tracker import novelty
from tracker.feeds import _story_headline, _story_summary_text
from tracker.notifiers import build_story_embed
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.scanners import AntigravityAcpScanner, AntigravityDesktopScanner, CliInsightsScanner, extract_antigravity_upcoming_features
from tracker.stories import build_stories


SAMPLE_CHANGELOG = """
## 1.5.20

- Added `agy conversations compact` to shrink idle saved conversations by deduplicating repeated turn metadata while keeping the original files as backups.
- Improved custom models (`customModels` entries and model URLs such as `gemini-api://...`) to accept `xhigh` and `max` reasoning efforts via `--effort` and `thinkingLevel`.
- Fixed a typo in a rarely seen help string on legacy terminals.

## 1.5.19

- Added `agy conversations list` to show saved conversations and their disk usage.
"""


class CliInsightsTests(unittest.TestCase):
    def test_extract_markdown_and_embedded_binary_changelog(self) -> None:
        sections = extract_markdown_changelog_sections(SAMPLE_CHANGELOG)
        self.assertIn("1.5.20", sections)
        self.assertIn("1.5.19", sections)
        self.assertEqual(len(sections["1.5.20"]), 3)

        fake_bin = b"\x00\x01ELF_HEADER" + SAMPLE_CHANGELOG.encode("ascii") + b"\x00\x00BINARY_TAIL"
        bin_sections = extract_agy_embedded_changelog(fake_bin)
        self.assertIn("1.5.20", bin_sections)
        self.assertTrue(any("agy conversations compact" in b for b in bin_sections["1.5.20"]))

    def test_summarize_filters_bugfix_noise_and_classifies_topics(self) -> None:
        sections = extract_markdown_changelog_sections(SAMPLE_CHANGELOG)
        insights = summarize_cli_insights(
            tool_name="Antigravity CLI",
            old_ver="1.5.20",
            new_ver="1.5.21",
            raw_bullets=sections["1.5.20"],
            max_items=3,
            use_llm=False,
        )
        self.assertEqual(len(insights), 2)
        joined = " ".join(i["text"] for i in insights)
        self.assertIn("agy conversations compact", joined)
        self.assertIn("gemini-api://", joined)
        self.assertNotIn("typo", joined)

    def test_end_to_end_story_embed_feed_and_png_card(self) -> None:
        card = build_cli_insights_card(
            tool_slug="antigravity-cli",
            tool_name="Antigravity CLI",
            provider_slug="google",
            provider_name="Google",
            accent_color="#4285F4",
            old_version="1.5.24",
            new_version="1.5.25",
            insights=[
                {
                    "topic": "Conversation Maintenance",
                    "text": "The new `agy conversations compact` command **deduplicates turn metadata to shrink idle storage** while preserving original files as backups.",
                },
                {
                    "topic": "Extended Reasoning Control",
                    "text": "Custom models and `gemini-api://` endpoints now support `xhigh` and `max` `--effort` settings to **allocate maximum thinking budgets**.",
                },
            ],
            evidence="cli_linux_x64.tar.gz (agy binary + embedded changelog)",
            source_text="official public Antigravity CLI releases.",
            links=[{"label": "CLI release feed", "url": "https://antigravity.google/docs/changelog.md"}],
            detected_at="2026-12-07T09:00:00+00:00",
            icon_slug="antigravity",
        )
        stories = build_stories([card], catalog=ReleasedCatalog({}, set()), pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        story = stories[0]
        self.assertTrue(story.get("is_cli_insights"))
        self.assertEqual(story.get("title"), "New Antigravity CLI Insights")
        self.assertEqual(story.get("insights_icon_slug"), "antigravity")
        self.assertEqual(story.get("build_transition"), "1.5.24 -> 1.5.25")

        self.assertEqual(_story_headline(story), "New Antigravity CLI Insights")
        summary = _story_summary_text(story)
        self.assertIn("1.5.24 -> 1.5.25", summary)
        self.assertIn("Conversation Maintenance", summary)

        embed = build_story_embed(story, github_user="statswire")
        self.assertEqual(embed["title"], "New Antigravity CLI Insights")
        self.assertIn("1.5.24 -> 1.5.25", embed["description"])
        self.assertIn("antigravity.png", embed["thumbnail"]["url"])
        self.assertIn("statswire.github.io/modelpulse", embed["description"])

        png = render_alert_card_png(story)
        self.assertIsNotNone(png)
        assert png is not None
        im = Image.open(io.BytesIO(png))
        self.assertEqual(im.width, 1200)
        self.assertGreaterEqual(im.height, 630)

    def test_acp_scanner_accepts_canonical_registry_version_jump(self) -> None:
        scanner = AntigravityAcpScanner()
        cands = scanner._candidate_versions(["1.4.1", "1.4.4"], registry_vers=["1.5.2"])
        self.assertIn("1.5.2", cands)
        self.assertIn("1.5.3", cands)

    def test_extract_antigravity_upcoming_features_and_zero_model_diff_dedup(self) -> None:
        old_rodata = (
            b"/exa.language_server_pb.LanguageServerService/Login\x00"
            b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/FetchQuotaStatus\x00"
            b"gemini-3-pro\x00"
        )
        new_rodata = (
            old_rodata
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/GenerateAgentAvatars\x00"
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/CreateUserPlugin\x00"
            + b"/exa.language_server_pb.LanguageServerService/JjSyncBuildState\x00"
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/DeleteRemoteControlCacheidx\x00"
            + b"DeleteRemoteControlCache\x00"
            + b"AGY_CLI_SWARM_BEE\x00G1_ULTRA_LITE_TIER\x00"
        )
        feats = extract_antigravity_upcoming_features(new_rodata)
        self.assertIn("GenerateAgentAvatars", feats["rpcs"])
        self.assertIn("CreateUserPlugin", feats["rpcs"])
        self.assertIn("JjSyncBuildState", feats["rpcs"])
        self.assertIn("DeleteRemoteControlCache", feats["rpcs"])
        self.assertNotIn("Login", feats["rpcs"])
        self.assertNotIn("FetchQuotaStatus", feats["rpcs"])
        self.assertIn("AGY_CLI_SWARM_BEE", feats["flags"])
        self.assertIn("G1_ULTRA_LITE_TIER", feats["flags"])

        # End-to-end diff_two_builds with 0 new model IDs still emits a rich Insights card once
        scanner = AntigravityDesktopScanner()
        old_b = {"version": "2.38.0", "channel": "stable", "binary_url": "https://example/old", "feed_url": "https://example/feed"}
        new_b1 = {"version": "1.0.20261207 (Insiders)", "channel": "insiders", "binary_url": "https://example/new1", "feed_url": "https://example/feed"}
        new_b2 = {"version": "1.0.20261208 (Insiders)", "channel": "insiders", "binary_url": "https://example/new2", "feed_url": "https://example/feed"}

        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanner, "get_build_timestamp", return_value="2026-12-07T09:00:00+00:00"), \
                 patch.object(scanner, "get_rodata_for_build", side_effect=lambda b: old_rodata if b["channel"] == "stable" else new_rodata), \
                 patch.object(scanner, "get_full_rodata_for_build", side_effect=lambda b: old_rodata if b["channel"] == "stable" else new_rodata):
                cards1 = scanner.diff_two_builds(old_b, new_b1, include_feature_rpcs=True, include_feature_insights=True)
                ins_cards1 = [c for c in cards1 if c.get("cli_insights")]
                self.assertEqual(len(ins_cards1), 1)
                self.assertEqual(ins_cards1[0]["title"], "New Antigravity Insiders Insights")
                self.assertEqual(ins_cards1[0]["scanner"], "antigravity")
                self.assertGreaterEqual(len(ins_cards1[0]["cli_insights"]), 3)

                # Next daily Insiders build with same features reuses prior card ID (no duplicate spam!)
                cards2 = scanner.diff_two_builds(old_b, new_b2, include_feature_rpcs=True, include_feature_insights=True)
                ins_cards2 = [c for c in cards2 if c.get("cli_insights")]
                self.assertEqual(len(ins_cards2), 1)
                self.assertEqual(ins_cards2[0]["id"], ins_cards1[0]["id"])

    def test_novelty_apply_never_strips_claude_code_v2_cli_insights(self) -> None:
        card = build_cli_insights_card(
            tool_slug="claude-code",
            tool_name="Claude Code",
            provider_slug="anthropic",
            provider_name="Anthropic",
            accent_color="#f97316",
            old_version="2.1.336",
            new_version="2.1.337",
            insights=[{"topic": "Hooks, Plugins & MCP", "text": "Added `/plugin install <git address>`."}],
            evidence="anthropics/claude-code CHANGELOG.md",
            source_text="official Anthropic Claude Code changelog.",
            links=[{"label": "CHANGELOG", "url": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md"}],
            detected_at="2026-12-07T09:48:00+00:00",
            icon_slug="anthropic",
        )
        # Catalog containing Claude 4.7 (would otherwise flag "claude-code@2.1.337" as claude 2 superseded!)
        cat = ReleasedCatalog({"claude-4-7-opus": "2026-11-01"}, {"claude-4-7-opus"})
        kept = novelty.apply([card], catalog=cat)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["id"], card["id"])

    def test_codex_alpha_deduplicates_unchanged_cumulative_bullets(self) -> None:
        scanner = CliInsightsScanner()
        shared_bullets = [
            "Add on-demand lookup for subagent model choices",
            "Support launcher-provided MCP named pipes on Windows",
        ]
        fetches = [
            ("0.174.0", "0.176.0-alpha.41", list(shared_bullets), "2026-12-08T12:00:00Z", "https://example/41"),
            ("0.174.0", "0.176.0-alpha.42", list(shared_bullets), "2026-12-08T14:00:00Z", "https://example/42"),
            (
                "0.174.0",
                "0.176.0-alpha.43",
                ["Add voice push-to-talk mode for interactive sessions"] + list(shared_bullets),
                "2026-12-08T16:00:00Z",
                "https://example/43",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with (
                patch("tracker.scanners.BASELINES_FILE", bl_file),
                patch.object(scanner, "_fetch_claude_code_latest", return_value=None),
                patch.object(scanner, "_fetch_github_releases_latest", return_value=None),
                patch.object(scanner, "_fetch_codex_alpha_upcoming", side_effect=fetches),
                patch("tracker.cli_insights._llm_polish_insights", return_value=None),
            ):
                c1 = scanner.scan()
                c2 = scanner.scan()
                c3 = scanner.scan()

        self.assertEqual(len(c1), 1)
        self.assertEqual(len(c2), 1)
        # alpha.42 had identical cumulative bullets -> MUST keep alpha.41 card ID (no duplicate Discord ping!)
        self.assertEqual(c2[0]["id"], c1[0]["id"])
        # alpha.43 added a genuinely new bullet -> MUST emit a fresh card with ONLY the new feature!
        self.assertEqual(len(c3), 1)
        self.assertNotEqual(c3[0]["id"], c1[0]["id"])
        self.assertIn("alpha.43", c3[0]["id"])
        self.assertTrue(any("voice" in it["text"].lower() for it in c3[0]["cli_insights"]))
        self.assertFalse(any("named pipes" in it["text"].lower() for it in c3[0]["cli_insights"]))


if __name__ == "__main__":
    unittest.main()
