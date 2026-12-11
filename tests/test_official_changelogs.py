"""Regression tests for official Anthropic, OpenAI, and Google changelog & release-notes scanners."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from tracker import scanners
from tracker.stories import RELEASE_SCANNERS, SCANNER_LABELS


class TestOfficialChangelogRegistration(unittest.TestCase):
    def test_all_seven_official_changelogs_registered(self) -> None:
        feeds = {row[0]: row for row in scanners.HighAlphaLeakChannelsScanner.OFFICIAL_CHANGELOG_FEEDS}
        expected_urls = {
            "claude-changelog": "https://claude.com/changelog",
            "anthropic-api-release-notes": "https://platform.claude.com/docs/en/release-notes/overview.md",
            "openai-api-changelog": "https://developers.openai.com/api/docs/changelog.md",
            "openai-chatgpt-release-notes": "https://help.openai.com/en/articles/6825453-chatgpt-release-notes",
            "openai-model-release-notes": "https://help.openai.com/en/articles/9624314-model-release-notes",
            "gemini-api-changelog": "https://aistudio.google.com/docs/changelog.md",
            "gemini-apps-release-notes": "https://gemini.google/us/release-notes/?hl=en",
            "xai-api-release-notes": "https://docs.x.ai/developers/release-notes.md",
        }
        for key, url in expected_urls.items():
            self.assertIn(key, feeds)
            self.assertEqual(feeds[key][4], url)

    def test_markdown_api_changelogs_registered_in_doc_pages(self) -> None:
        doc_pages = {p["key"]: p["url"] for p in scanners.DocsAndGlobalRegistryScanner.DOCS_TARGETS}
        self.assertEqual(
            doc_pages.get("anthropic-api-release-notes"),
            "https://platform.claude.com/docs/en/release-notes/overview.md",
        )
        self.assertEqual(
            doc_pages.get("openai-api-changelog"),
            "https://developers.openai.com/api/docs/changelog.md",
        )
        self.assertEqual(
            doc_pages.get("gemini-api-changelog"),
            "https://aistudio.google.com/docs/changelog.md",
        )
        self.assertEqual(
            doc_pages.get("xai-api-release-notes"),
            "https://docs.x.ai/developers/release-notes.md",
        )

    def test_story_scanner_metadata_registered(self) -> None:
        self.assertIn("official-changelog", RELEASE_SCANNERS)
        self.assertEqual(SCANNER_LABELS.get("official-changelog"), "Official Changelog")


class TestOfficialChangelogExtractionAndFiltering(unittest.TestCase):
    def test_html_h2_strips_scripts_and_boilerplate(self) -> None:
        html_doc = """
        <html><head><script>var s = "<h2>claude-for-microsoft-365</h2>";</script></head>
        <body>
          <h2>Changelog</h2>
          <h2>December 9, 2026</h2>
          <h2>GPT-6.2 Astra and GPT-6.2 Sol in the OpenAI API</h2>
          <h2>Tax Checkup in ChatGPT</h2>
        </body></html>
        """
        entries = scanners.HighAlphaLeakChannelsScanner._extract_official_changelog_entries(html_doc, "html_h2")
        self.assertEqual(
            entries,
            [
                "GPT-6.2 Astra and GPT-6.2 Sol in the OpenAI API",
                "Tax Checkup in ChatGPT",
            ],
        )

    def test_html_h3_extracts_gemini_apps_entries(self) -> None:
        html_doc = """
        <html><body>
          <h2>2026.12.10</h2>
          <h3>Edit images with Nano Banana 3 in Gemini</h3>
          <h3>Forward an email, get the task done</h3>
        </body></html>
        """
        entries = scanners.HighAlphaLeakChannelsScanner._extract_official_changelog_entries(html_doc, "html_h3")
        self.assertEqual(
            entries,
            [
                "Edit images with Nano Banana 3 in Gemini",
                "Forward an email, get the task done",
            ],
        )

    def test_markdown_entries_skips_frontmatter_and_joins_wrapped_bullets(self) -> None:
        md_doc = """---
title: Release notes
---
> ## AI Agent Context
> - Full documentation index: https://aistudio.google.com/llms.txt

# Release notes

## December 10, 2026  {% id="12-10-2026" %}

*   **Gemini Omni 1.1 Flash deprecation**: `gemini-omni-1.1-flash` is
    [deprecated](/docs/deprecations) and routes to
    [`gemini-omni-1.2-flash`](/docs/models/gemini-omni-flash).
*   Launched **Gemini Transcribe 1** (`gemini-transcribe-1`) in the Gemini API.
"""
        entries = scanners.HighAlphaLeakChannelsScanner._extract_official_changelog_entries(md_doc, "md_entries")
        self.assertEqual(len(entries), 2)
        self.assertIn("gemini-omni-1.2-flash", entries[0])
        self.assertIn("gemini-transcribe-1", entries[1])

    def test_model_relevance_filter_rejects_ui_noise(self) -> None:
        match = scanners.HighAlphaLeakChannelsScanner._match_official_changelog_models
        self.assertEqual(match("Tax Checkup in ChatGPT"), [])
        self.assertEqual(match("IP Allowlist API is now available in beta"), [])
        self.assertEqual(match("Connect your lab results and find healthcare appointments in ChatGPT"), [])
        self.assertIn("gemini-transcribe-1", match("Launched Gemini Transcribe 1 (gemini-transcribe-1) in the API"))
        self.assertEqual(match("Edit images with Nano Banana 3 in Gemini"), ["nano-banana-3"])
        self.assertEqual(match("Introducing Claude Opus 5.6 for coding"), ["claude-opus-5.6"])
        self.assertEqual(match("GPT-6.3 Astra and GPT-6.3 Sol in the OpenAI API"), ["gpt-6.3"])
        self.assertEqual(match("Grok 4.8"), ["grok-4.8"])
        self.assertEqual(match("Grok 5"), ["grok-5"])
        xai_entries = scanners.HighAlphaLeakChannelsScanner._extract_official_changelog_entries(
            "## December\n\n### Grok 5\n\nGrok 5 is now live.\n",
            "md_entries",
        )
        self.assertIn("Grok 5", xai_entries)


class TestOfficialChangelogEndToEnd(unittest.TestCase):
    def test_seed_then_emit_only_new_model_entries(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        t0 = datetime(2026, 12, 10, 17, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(seconds=60)
        t2 = t0 + timedelta(seconds=1000)

        v1_pages = {
            "https://claude.com/changelog": "<html><body><h2>Auto mode for custom tools</h2></body></html>",
            "https://platform.claude.com/docs/en/release-notes/overview.md": "### December 9, 2026\n* Added async tools.\n",
            "https://developers.openai.com/api/docs/changelog.md": "## December 9, 2026\n- Improved streaming stability.\n",
            "https://help.openai.com/en/articles/6825453-chatgpt-release-notes": "<html><body><h2>Tax Checkup in ChatGPT</h2></body></html>",
            "https://help.openai.com/en/articles/9624314-model-release-notes": "<html><body><h2>GPT-6.2 Astra and GPT-6.2 Sol in the OpenAI API</h2></body></html>",
            "https://aistudio.google.com/docs/changelog.md": "## December 10, 2026\n* **Gemini Omni 1.1 Flash deprecation**: routes to `gemini-omni-1.2-flash`.\n",
            "https://gemini.google/us/release-notes/?hl=en": "<html><body><h3>Forward an email, get the task done</h3></body></html>",
        }

        v2_pages = dict(v1_pages)
        v2_pages["https://aistudio.google.com/docs/changelog.md"] = (
            "## December 10, 2026\n"
            "* **Gemini Transcribe 1 (`gemini-transcribe-1`)**: Launched in the Gemini API.\n"
            "* **UI polish**: Improved button spacing in AI Studio.\n"
            "* **Gemini Omni 1.1 Flash deprecation**: routes to `gemini-omni-1.2-flash`.\n"
        )
        v2_pages["https://claude.com/changelog"] = (
            "<html><body>"
            "<h2>Introducing Claude Opus 5.6</h2>"
            "<h2>Minor sidebar layout update</h2>"
            "<h2>Auto mode for custom tools</h2>"
            "</body></html>"
        )

        baselines: dict = {}
        with patch.object(scanners, "_http_get_text", side_effect=lambda url, **kw: v1_pages[url]):
            cards0, changed0 = scanner._scan_official_changelogs(baselines, now_dt=t0)
            self.assertEqual(cards0, [])
            self.assertTrue(changed0)
            self.assertEqual(len(baselines["official_changelog_seen_entries"]), 7)

            # Within poll window -> throttled
            cards1, changed1 = scanner._scan_official_changelogs(baselines, now_dt=t1)
            self.assertEqual(cards1, [])
            self.assertFalse(changed1)

        with patch.object(scanners, "_http_get_text", side_effect=lambda url, **kw: v2_pages[url]):
            cards2, changed2 = scanner._scan_official_changelogs(baselines, now_dt=t2)
            self.assertTrue(changed2)
            self.assertEqual(len(cards2), 2)
            by_provider = {c["provider_slug"]: c for c in cards2}
            self.assertIn("google", by_provider)
            self.assertIn("anthropic", by_provider)
            self.assertEqual(by_provider["google"]["scanner"], "official-changelog")
            self.assertEqual(by_provider["google"]["category"], "official-release")
            self.assertEqual(by_provider["google"]["models"][0]["id"], "gemini-transcribe-1")
            self.assertEqual(by_provider["anthropic"]["models"][0]["id"], "claude-opus-5.6")
            self.assertEqual(by_provider["google"]["prior_absent_at"], t0.isoformat())
            self.assertIn("gemini-transcribe-1", by_provider["google"]["evidence_diff"])


if __name__ == "__main__":
    unittest.main()
