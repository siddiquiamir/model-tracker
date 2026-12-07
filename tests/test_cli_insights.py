"""Unit tests for Multi-CLI Insights extraction, story aggregation, Discord embeds, and PNG card rendering."""

from __future__ import annotations

import io
import unittest

from PIL import Image

from tracker.card_renderer import render_alert_card_png
from tracker.cli_insights import (
    build_cli_insights_card,
    extract_agy_embedded_changelog,
    extract_markdown_changelog_sections,
    summarize_cli_insights,
)
from tracker.feeds import _story_headline, _story_summary_text
from tracker.notifiers import build_story_embed
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.scanners import AntigravityAcpScanner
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


if __name__ == "__main__":
    unittest.main()
