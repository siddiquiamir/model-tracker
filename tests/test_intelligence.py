import io
import json
import hashlib
import os
from contextlib import ExitStack
import tarfile
import pathlib
import tempfile
import struct
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tracker.intelligence import DevinCliScanner, ModelRegistryScanner, ModelsDevApiScanner, ModelsDevGitScanner, IdentityLedger, archive_members, classify_known, compact_evidence, desktop_builds, evidence_confidence, extract_registry, family, historical_backfill, intelligence_metrics, reconcile_identities, registry_diff, verify_digest, _read, _trusted_url


class CloudBillingTests(unittest.TestCase):
    def test_missing_credentials_are_visible_without_network_requests(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        with patch.dict(os.environ, {}, clear=True), patch.object(scanner, "_mint_gcp_bearer_token", return_value=("", "")), patch("tracker.scanners._http_get_json") as fetch:
            self.assertEqual(scanner._scan_cloud_billing_skus({}, set()), ([], False))
            self.assertEqual(scanner._scan_live_provider_apis({}), ([], False))
        fetch.assert_not_called()
        for source in ("cloud-billing", "gemini-v1alpha", "gemini-v1beta"):
            self.assertEqual(scanner.source_health[source]["status"], "disabled")
            self.assertEqual(scanner.source_health[source]["reason"], "missing_credentials")

    def test_vertex_service_matches_public_catalog(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        self.assertEqual(HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID, "C7E2-9256-1C43")

    def test_billing_words_are_not_model_suffixes(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        for description in ("Generate content input token count gemini 4 carbon text batch", "Gemini 4 Carbon Online Prediction Text Output", "Gemini 4 Carbon audio caching"):
            with self.subTest(description=description):
                self.assertEqual([model.lower() for model in HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE.findall(description)], ["gemini 4 carbon"])
        self.assertEqual(HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE.findall("Gemini 6 Unfamiliar Online Prediction"), ["Gemini 6 Unfamiliar"])
        self.assertEqual(HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE.findall("Gemini 4 Carbon Cyber Permissive Global Text Input - Online Predictions"), ["Gemini 4 Carbon Cyber Permissive"])
        self.assertEqual(HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE.findall("Gemini 4 Carbon Regional Text Input Caching Batch"), ["Gemini 4 Carbon"])

    def test_first_scan_surfaces_unknown_families_when_reference_catalog_exists(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        page = {"skus": [{"description": "Gemini 4 Argon Global Text Input"}, {"description": "Gemini 4 Carbon Cyber Permissive Global Text Input"}]}
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("test-token", "test")), patch("tracker.scanners._http_get_json", return_value=page):
            cards, changed = scanner._scan_cloud_billing_skus({}, {"gemini4argon"})
        self.assertTrue(changed)
        self.assertEqual([model["id"] for card in cards for model in card["models"]], ["gemini-4-carbon-cyber-permissive"])

    def test_complete_catalog_aggregates_family_and_qualifies_availability(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-argon"]}}
        pages = [{"skus": [{"description": "Gemini 4 Carbon Online Prediction Text Input"}], "nextPageToken": "second"}, {"skus": [{"description": "Gemini 4 Carbon Batch Prediction Text Output"}]}]
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("test-token", "test")), patch("tracker.scanners._http_get_json", side_effect=pages):
            cards, changed = scanner._scan_cloud_billing_skus(baselines, set())
        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["models"][0]["id"], "gemini-4-carbon")
        self.assertEqual(baselines["cloud_billing_skus"]["sku_counts"]["gemini-4-carbon"], 2)
        self.assertEqual(len(cards[0]["sku_samples"]), 2)
        self.assertIn("not confirmation", cards[0]["disclaimer_1"])

    def test_incomplete_pages_do_not_advance_baseline(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        initial = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-argon"], "sku_counts": {"gemini-4-argon": 1}}}
        for last_page in (RuntimeError("temporary failure"), {}, {"skus": "invalid"}):
            with self.subTest(last_page=last_page):
                baselines = json.loads(json.dumps(initial))
                pages = [{"skus": [{"description": "Gemini 4 Carbon"}], "nextPageToken": "second"}, last_page]
                with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("test-token", "test")), patch("tracker.scanners._http_get_json", side_effect=pages):
                    cards, changed = scanner._scan_cloud_billing_skus(baselines, set())
                self.assertEqual(cards, [])
                self.assertFalse(changed)
                self.assertEqual(baselines, initial)

    def test_page_limit_does_not_save_partial_catalog(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        pages = [{"skus": [{"description": "Gemini 4 Carbon"}], "nextPageToken": str(index + 1)} for index in range(15)]
        baselines = {}
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("test-token", "test")), patch("tracker.scanners._http_get_json", side_effect=pages):
            cards, changed = scanner._scan_cloud_billing_skus(baselines, set())
        self.assertEqual((cards, changed, baselines), ([], False, {}))

    def test_repeated_page_token_does_not_save_partial_catalog(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        page = {"skus": [{"description": "Gemini 4 Carbon"}], "nextPageToken": "repeated"}
        baselines = {}
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("test-token", "test")), patch("tracker.scanners._http_get_json", return_value=page) as fetch:
            cards, changed = scanner._scan_cloud_billing_skus(baselines, set())
        self.assertEqual((cards, changed, baselines), ([], False, {}))
        self.assertEqual(fetch.call_count, 2)

    def test_keyless_public_billing_fallback_preserves_disabled_api_health_and_fails_closed(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-argon"], "sku_counts": {"gemini-4-argon": 1}}}
        with patch.dict(os.environ, {}, clear=True), patch.object(scanner, "_mint_gcp_bearer_token", return_value=("", "")):
            self.assertEqual(scanner._scan_cloud_billing_skus(baselines, set()), ([], False))
            with patch.object(scanner, "_fetch_keyless_public_skus", side_effect=RuntimeError("rpc error")):
                self.assertEqual(scanner._scan_public_cloud_billing_skus(baselines, set()), ([], False))
            self.assertEqual(scanner.source_health["cloud-billing"]["status"], "disabled")
            self.assertEqual(scanner.source_health["cloud-billing-public"]["status"], "failed")
            self.assertEqual(baselines["cloud_billing_skus"]["sku_counts"], {"gemini-4-argon": 1})

            sample_skus = [{"skuId": "sku-1", "rawDescription": "Gemini 4 Carbon Online Prediction Text Input", "description": "Gemini 4 Carbon Online Prediction Text Input ($1.00)"}]
            with patch.object(scanner, "_fetch_keyless_public_skus", return_value=sample_skus):
                cards, changed = scanner._scan_public_cloud_billing_skus(baselines, set())
            self.assertTrue(changed)
            self.assertEqual(scanner.source_health["cloud-billing-public"]["status"], "ok")
            self.assertEqual(cards[0]["models"][0]["id"], "gemini-4-carbon")
            self.assertEqual(baselines["cloud_billing_skus"]["sku_counts"], {"gemini-4-argon": 1, "gemini-4-carbon": 1})

    def test_billing_sku_regex_matches_nano_banana_and_emits_only_unseen_version(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        regex = HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE
        self.assertEqual(
            [m.lower() for m in regex.findall("Generate content output token count gemini nano banana 3 image")],
            ["gemini nano banana 3"],
        )
        self.assertEqual(
            [m.lower() for m in regex.findall("Gemini Nano Banana 3 Global Image Output - Priority Predictions")],
            ["gemini nano banana 3"],
        )
        self.assertEqual(
            [m.lower() for m in regex.findall("Generate content input token count gemini nano banana 2.1 text")],
            ["gemini nano banana 2.1"],
        )
        self.assertEqual(
            [m.lower() for m in regex.findall("Gemini Nano Banana 3 Pro Global Image Output")],
            ["gemini nano banana 3 pro"],
        )
        self.assertEqual(
            [m.lower() for m in regex.findall("Magenta Realtime 3 Audio Streaming Output")],
            ["magenta realtime 3"],
        )

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-argon"], "sku_counts": {"gemini-4-argon": 1}}}
        sample_skus = [
            {
                "skuId": "8C34-A523-8BDD",
                "rawDescription": "Generate content input token count gemini nano banana 2.1 text",
                "description": "Generate content input token count gemini nano banana 2.1 text (1.50 USD per 1,000,000 count)",
            },
            {
                "skuId": "80F2-FBEF-CB71",
                "rawDescription": "Generate content output token count gemini nano banana 3 image",
                "description": "Generate content output token count gemini nano banana 3 image (30.00 USD per 1,000,000 count)",
            },
            {
                "skuId": "19AB-CB68-5EE4",
                "rawDescription": "Gemini Nano Banana 3 Global Image Output - Online Predictions",
                "description": "Gemini Nano Banana 3 Global Image Output - Online Predictions (30.00 USD per 1,000,000 count)",
            },
        ]
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=sample_skus):
            cards, changed = scanner._scan_public_cloud_billing_skus(baselines, {"gemininanobanana21"})
        self.assertTrue(changed)
        self.assertEqual([m["id"] for c in cards for m in c["models"]], ["gemini-nano-banana-3"])
        self.assertEqual(baselines["cloud_billing_skus"]["sku_counts"]["gemini-nano-banana-3"], 2)
        self.assertIn("gemini-nano-banana-2.1", baselines["cloud_billing_skus"]["seen_model_families"])

    def test_live_provider_api_403_falls_back_to_browser_tls_and_tags_persistent_errors(self):
        import io
        import urllib.error
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"live_provider_api_models": {"xai": ["grok-4"]}}
        err_403 = urllib.error.HTTPError("https://api.x.ai/v1/models", 403, "Forbidden", {}, io.BytesIO(b"error code: 1010"))
        with (
            patch.dict(os.environ, {"XAI_API_KEY": "xai-test-key"}, clear=True),
            patch("tracker.scanners._http_get_json", side_effect=err_403),
            patch(
                "tracker.scanners._http_get_json_browser",
                return_value={"data": [{"id": "grok-4"}, {"id": "grok-5-beta"}]},
            ) as browser_get,
        ):
            cards, changed = scanner._scan_live_provider_apis(baselines, fast_only=True)
        self.assertTrue(changed)
        self.assertEqual(browser_get.call_count, 1)
        self.assertEqual(scanner.source_health["live-api-xai"]["status"], "ok")
        self.assertEqual([m["id"] for c in cards for m in c["models"]], ["grok-5-beta"])

        scanner2 = HighAlphaLeakChannelsScanner()
        perm_403 = urllib.error.HTTPError(
            "https://api.x.ai/v1/models",
            403,
            "Forbidden",
            {},
            io.BytesIO(b'{"code":"permission-denied","error":"Your team has no credits"}'),
        )
        with (
            patch.dict(os.environ, {"XAI_API_KEY": "xai-test-key"}, clear=True),
            patch("tracker.scanners._http_get_json", side_effect=perm_403),
            patch("tracker.scanners._http_get_json_browser", side_effect=perm_403),
        ):
            cards2, _ = scanner2._scan_live_provider_apis({"live_provider_api_models": {"xai": ["grok-4"]}}, fast_only=True)
        self.assertEqual(cards2, [])
        self.assertEqual(scanner2.source_health["live-api-xai"]["status"], "failed")
        self.assertIn("permission-denied", scanner2.source_health["live-api-xai"]["reason"])

    def test_cloud_billing_stays_separate_story_and_renders_dedicated_pricing_card(self):
        from tracker.card_renderer import render_alert_card_png
        from tracker.pricing import PricingCatalog
        from tracker.scanners import HighAlphaLeakChannelsScanner
        from tracker.stories import build_stories, story_x_text

        skus = [
            {"skuId": "1", "serviceId": "AEFD-7695-64FA", "serviceName": "Gemini API", "rawDescription": "Generate content input token count gemini nano banana 3 text", "description": "Generate content input token count gemini nano banana 3 text (1.50 USD per 1,000,000 count)"},
            {"skuId": "2", "serviceId": "AEFD-7695-64FA", "serviceName": "Gemini API", "rawDescription": "Generate content output token count gemini nano banana 3 text", "description": "Generate content output token count gemini nano banana 3 text (7.50 USD per 1,000,000 count)"},
            {"skuId": "3", "serviceId": "AEFD-7695-64FA", "serviceName": "Gemini API", "rawDescription": "Generate content cached input token count gemini nano banana 3 text", "description": "Generate content cached input token count gemini nano banana 3 text (0.15 USD per 1,000,000 count)"},
            {"skuId": "4", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Nano Banana 3 Global Image Output - Online Predictions", "description": "Gemini Nano Banana 3 Global Image Output - Online Predictions (30.00 USD per 1,000,000 count)"},
            {"skuId": "5", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Nano Banana 3 Global Image Output - Batch Predictions", "description": "Gemini Nano Banana 3 Global Image Output - Batch Predictions (15.00 USD per 1,000,000 count)"},
            {"skuId": "6", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Nano Banana 3 Global Image Output - Priority Predictions", "description": "Gemini Nano Banana 3 Global Image Output - Priority Predictions (54.00 USD per 1,000,000 count)"},
        ]
        bp = HighAlphaLeakChannelsScanner._summarize_billing_skus(skus, "gemini-nano-banana-3")
        self.assertEqual(bp["services_label"], "Gemini API & Vertex AI")
        self.assertEqual(bp["headline_price"], "$1.50 / $7.50 per 1M")
        self.assertTrue(any(r["label"] == "Image Output" and "$30.00" in r["text"] for r in bp["rows"]))

        quota_card = {
            "id": "vertex-quota-google-f8d368ea",
            "scanner": "vertex-ai-quotas",
            "header": "GOOGLE CLOUD QUOTA REGISTRY · GOOGLE",
            "title": "New GOOGLE Model(s) on Google Gemini API: gemini-nano-banana-3",
            "models": [{"id": "gemini-nano-banana-3", "name": "base_model:gemini-nano-banana-3"}],
            "provider_name": "GOOGLE",
            "provider_slug": "google",
            "detected_at": "2026-12-08T03:33:53Z",
        }
        billing_card = {
            "id": "cloud-billing-vertex-698aeef8",
            "scanner": "cloud-billing",
            "header": "CLOUD BILLING PRICING · GOOGLE",
            "title": "Gemini Nano Banana 3 Spotted in Google Cloud Billing Catalog (65 Gemini API & Vertex AI SKUs)",
            "models": [{"id": "gemini-nano-banana-3", "name": "Gemini Nano Banana 3 (65 billing SKUs)"}],
            "provider_name": "GOOGLE",
            "provider_slug": "google",
            "billing_pricing": bp,
            "detected_at": "2026-12-08T10:55:10Z",
        }
        stories = build_stories(
            [quota_card, billing_card],
            now=datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc),
            pricing_catalog=PricingCatalog({}),
        )
        by_id = {s["id"]: s for s in stories}
        self.assertIn("story-gemini-nano-banana-3", by_id)
        self.assertIn("story-billing-gemini-nano-banana-3", by_id)
        # Original leak story keeps its 03:33 UTC timestamp and single Vertex Quota source untouched
        self.assertEqual(by_id["story-gemini-nano-banana-3"]["updated_at"], "2026-12-08T03:33:53Z")
        self.assertEqual(by_id["story-gemini-nano-banana-3"]["source_count"], 1)
        self.assertFalse(by_id["story-gemini-nano-banana-3"].get("is_billing"))
        # Separate billing story carries clean title, pricing rows, X draft, and renders a PNG card
        b_story = by_id["story-billing-gemini-nano-banana-3"]
        self.assertTrue(b_story.get("is_billing"))
        self.assertEqual(b_story["title"], "Gemini Nano Banana 3")
        self.assertIn("$30.00", story_x_text(b_story))
        png = render_alert_card_png(b_story)
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG"))

    def test_amp_cli_extractor_and_elf_bun_diff(self):
        import re
        import struct
        from tracker.extractor import extract_models_from_text
        from tracker.scanners import HighAlphaLeakChannelsScanner

        sample = "claude-mythos-5-2 gpt-6-astra gpt-6-cyber gpt-saffron gpt-marigold gpt-indigo gpt-token gpt-client"
        extracted = extract_models_from_text(sample)
        self.assertIn("gpt-saffron", extracted)
        self.assertIn("gpt-marigold", extracted)
        codenames = HighAlphaLeakChannelsScanner._extract_amp_registry_codenames(sample)
        self.assertIn("gpt-indigo", codenames)
        self.assertNotIn("gpt-token", codenames)
        self.assertNotIn("gpt-client", codenames)

        def make_fake_bun_elf(payload: bytes) -> bytes:
            shstr = b"\x00.shstrtab\x00.bun\x00"
            bun_off = 4096
            shstr_off = bun_off + len(payload)
            sh_off = shstr_off + len(shstr)
            head = bytearray(64)
            head[0:4] = b"\x7fELF"
            struct.pack_into("<Q", head, 40, sh_off)
            struct.pack_into("<HHH", head, 58, 64, 3, 1)
            sec0 = bytes(64)
            sec1 = bytearray(64)
            struct.pack_into("<I", sec1, 0, 1)  # .shstrtab
            struct.pack_into("<QQ", sec1, 24, shstr_off, len(shstr))
            sec2 = bytearray(64)
            struct.pack_into("<I", sec2, 0, 11)  # .bun
            struct.pack_into("<QQ", sec2, 24, bun_off, len(payload))
            pad = bytes(bun_off - 64)
            return bytes(head) + pad + payload + shstr + sec0 + bytes(sec1) + bytes(sec2)

        elf_v2 = make_fake_bun_elf(b"gpt-6-astra gpt-6-cyber gpt-saffron gpt-marigold gemini-4-neon")

        class _FakeResp:
            def __init__(self, data: bytes, start: int, end: int, total: int):
                self._data = data
                self.status = 206
                self.headers = {"Content-Range": f"bytes {start}-{end}/{total}", "Last-Modified": "Tue, 08 Dec 2026 08:00:35 GMT"}
            def read(self, n: int = -1) -> bytes:
                return self._data
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=30):
            rng = req.get_header("Range")
            m = re.match(r"bytes=(\d+)-(\d+)", rng)
            s, e = int(m.group(1)), int(m.group(2))
            return _FakeResp(elf_v2[s : e + 1], s, e, len(elf_v2))

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"amp_cli": {"version": "0.0.1796702438-g53683a", "models": ["gpt-6-astra", "gpt-6-cyber", "gemini-4-neon"]}}
        with (
            patch("tracker.scanners._http_get_text", return_value="0.0.1796716835-g8f3db1\n"),
            patch("urllib.request.urlopen", side_effect=fake_urlopen),
        ):
            cards, changed = scanner._scan_amp_cli(baselines, {"gpt6astra", "gpt6cyber", "gemini4neon"})
        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        self.assertEqual(sorted(m["id"] for m in cards[0]["models"]), ["gpt-marigold", "gpt-saffron"])
        self.assertEqual(cards[0]["provider_slug"], "openai")
        self.assertEqual(baselines["amp_cli"]["version"], "0.0.1796716835-g8f3db1")


class GoogleNpmTests(unittest.TestCase):
    def test_cli_and_core_are_registered(self):
        from tracker.scanners import NpmCliAndSdkScanner

        packages = {config["pkg"] for config in NpmCliAndSdkScanner.PACKAGES}
        self.assertTrue({"@google/genai", "@google/gemini-cli", "@google/gemini-cli-core"} <= packages)

    def test_single_tag_change_is_detected_once_across_scans(self):
        from tracker.scanners import NpmCliAndSdkScanner

        scanner = NpmCliAndSdkScanner()
        config = next(config for config in scanner.PACKAGES if config["pkg"] == "@google/gemini-cli-core")
        observed = {}
        metadata = {"version": "1.0.0", "dist": {"tarball": "https://registry.npmjs.org/core.tgz"}}
        with patch("tracker.scanners._http_get_json", return_value=metadata), patch.object(scanner, "_extract_npm_tarball_models", return_value={"gemini-4-argon"}):
            self.assertEqual(scanner.scan_package(config, {}, set(), observed), [])
        metadata["version"] = "1.0.1"
        models = {"gemini-4-argon", "gemini-4-carbon", "gemini-4-carbon-preview"}
        with patch("tracker.scanners._http_get_json", return_value=metadata), patch.object(scanner, "_extract_npm_tarball_models", return_value=models):
            cards = scanner.scan_package(config, {}, set(), observed)
            self.assertEqual({model["id"] for model in cards[0]["models"]}, models - {"gemini-4-argon"})
            self.assertEqual(scanner.scan_package(config, {}, set(), observed), [])

    def test_track_changes_do_not_reannounce_models_or_truncate_evidence(self):
        from tracker.scanners import NpmCliAndSdkScanner

        scanner = NpmCliAndSdkScanner()
        config = next(config for config in scanner.PACKAGES if config["pkg"] == "@google/gemini-cli")
        observed = {config["pkg"]: {"version": "1.0.0", "models": ["gemini-4-argon"]}}
        metadata = [{"version": version, "dist": {"tarball": "https://registry.npmjs.org/core.tgz"}} for version in ("1.0.0", "1.1.0-preview", "1.2.0-nightly")]
        added = {f"gemini-4-carbon-variant-{index}" for index in range(12)}
        with patch("tracker.scanners._http_get_json", side_effect=metadata), patch.object(scanner, "_extract_npm_tarball_models", side_effect=[{"gemini-4-argon"}, added, {"gemini-4-argon"}]):
            cards = scanner.scan_package(config, {}, set(), observed)
        self.assertEqual(len(cards), 1)
        self.assertEqual({model["id"] for model in cards[0]["models"]}, added)

    def test_failed_tarball_does_not_consume_pending_identifiers(self):
        from tracker.scanners import NpmCliAndSdkScanner

        scanner = NpmCliAndSdkScanner()
        config = next(config for config in scanner.PACKAGES if config["pkg"] == "@google/gemini-cli")
        observed = {config["pkg"]: {"version": "1.0.0", "models": ["gemini-4-argon"]}}
        initial = json.loads(json.dumps(observed))
        metadata = [{"version": version, "dist": {"tarball": "https://registry.npmjs.org/core.tgz"}} for version in ("1.0.1", "1.1.0-preview", "1.2.0-nightly")]
        with patch("tracker.scanners._http_get_json", side_effect=metadata), patch.object(scanner, "_extract_npm_tarball_models", side_effect=[{"gemini-4-carbon"}, RuntimeError("download failed")]):
            with self.assertRaises(RuntimeError):
                scanner.scan_package(config, {}, set(), observed)
        self.assertEqual(observed, initial)


class GeminiApiTests(unittest.TestCase):
    def test_pagination_catches_later_identifiers_without_leaking_keys(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        added = {f"gemini-4-carbon-variant-{index}" for index in range(12)}
        pages = [{"models": [{"name": "models/gemini-4-argon"}], "nextPageToken": "second"}, {"models": [{"name": "models/" + model} for model in sorted(added)]}, {"models": []}]
        baselines = {"live_provider_api_models": {"gemini": ["gemini-4-argon"]}}
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-credential"}, clear=True), patch("tracker.scanners._http_get_json", side_effect=pages) as fetch:
            cards, changed = scanner._scan_live_provider_apis(baselines)
        self.assertTrue(changed)
        self.assertEqual({model["id"] for model in cards[0]["models"]}, added)
        self.assertIn("pageToken=second", fetch.call_args_list[1].args[0])
        for call in fetch.call_args_list:
            self.assertNotIn("test-credential", call.args[0])
            self.assertEqual(call.kwargs["extra_headers"]["x-goog-api-key"], "test-credential")

    def test_failed_version_does_not_forget_old_sightings_or_save_partial_pages(self):
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"live_provider_api_models": {"gemini": ["gemini-4-argon", "gemini-4-carbon"]}}
        initial = json.loads(json.dumps(baselines))
        pages = [{"models": [{"name": "models/gemini-4-future"}], "nextPageToken": "second"}, RuntimeError("failed page"), {"models": [{"name": "models/gemini-4-argon"}]}]
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-credential"}, clear=True), patch("tracker.scanners._http_get_json", side_effect=pages):
            cards, changed = scanner._scan_live_provider_apis(baselines)
        self.assertEqual((cards, changed, baselines), ([], False, initial))


class StoryAlertTests(unittest.TestCase):
    def test_only_new_evidence_or_identifiers_need_new_receipts(self):
        from tracker.engine import _story_alert_marks

        original = {"id": "story-carbon", "kind": "leak", "card_ids": ["npm-old"], "models": [{"id": "gemini-4-carbon"}]}
        receipts = _story_alert_marks(original)
        self.assertEqual(_story_alert_marks({**original, "updated_at": "later"}), receipts)
        self.assertFalse(_story_alert_marks({**original, "card_ids": ["npm-old", "billing-new"]}) <= receipts)
        self.assertFalse(_story_alert_marks({**original, "models": [{"id": "gemini-4-carbon-preview"}]}) <= receipts)
        self.assertTrue(_story_alert_marks({**original, "card_ids": []}) <= receipts)
        self.assertIn("story-carbon#release", _story_alert_marks({**original, "kind": "release"}))

    def test_existing_intelligence_story_migration_is_silent_and_failed_new_evidence_retries(self):
        from tracker.engine import TrackerEngine

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = pathlib.Path(directory)
            engine = TrackerEngine()
            engine.intelligence_scanners = []
            timestamp = datetime.now(timezone.utc).isoformat()
            story = {"id": "story-carbon", "kind": "unverified", "intelligence_only": True, "card_ids": ["npm-old"], "models": [{"id": "gemini-4-carbon"}], "updated_at": timestamp, "detected_at": timestamp, "backfill": False}
            (root / "data").mkdir()
            (root / "data/feed.json").write_text(json.dumps({"stories": [story], "cards": []}), encoding="utf-8")
            (root / "data/seen_ids.json").write_text(json.dumps([story["id"]]), encoding="utf-8")
            for name, path in {"ROOT_DIR": root, "DATA_DIR": root / "data", "DOCS_DATA_DIR": root / "docs/data", "FEED_FILE": root / "data/feed.json", "DOCS_FEED_FILE": root / "docs/data/feed.json", "SEEN_FILE": root / "data/seen_ids.json", "SCANNER_RUNS_FILE": root / "cache/runs.json"}.items():
                stack.enter_context(patch("tracker.engine." + name, path))
            for attribute in ("ag_scanner", "ag_ide_scanner", "ag_cli_scanner", "ag_acp_scanner", "cli_insights_scanner", "npm_scanner", "kimi_router_scanner", "docs_scanner", "arena_scanner", "hf_scanner", "high_alpha_scanner", "openai_spec_scanner"):
                stack.enter_context(patch.object(getattr(engine, attribute), "scan", return_value=[]))
            stack.enter_context(patch("tracker.engine._public_names_snapshot", return_value=[]))
            stack.enter_context(patch("tracker.engine.novelty.get_catalog", return_value=None))
            pricing = type("Pricing", (), {"lookup": lambda self, raw: ""})()
            stack.enter_context(patch("tracker.engine.pricing_mod.get_pricing_catalog", return_value=pricing))
            stack.enter_context(patch("tracker.engine.pricing_mod.enrich_cards_with_pricing"))
            stack.enter_context(patch("tracker.engine.story_mod.story_x_text", return_value="draft"))
            stories = stack.enter_context(patch("tracker.engine.story_mod.build_stories", return_value=[story]))
            send = stack.enter_context(patch("tracker.engine.send_discord_webhook",
                                             side_effect=[{"story-carbon": "101"}, {}, {"story-other": "102"}]))
            stack.enter_context(patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://example.invalid/webhook"}))
            engine.run_all_scans()
            send.assert_not_called()
            stories.return_value = [{**story, "card_ids": ["npm-old", "billing-new"]},
                                    {**story, "id": "story-other", "card_ids": ["other"]}]
            engine.run_all_scans()
            self.assertEqual(send.call_count, 2)
            # Simulate interruption between receipt write and the seen checkpoint.
            (root / "data/seen_ids.json").write_text(json.dumps([story["id"]]), encoding="utf-8")
            engine.run_all_scans()
            engine.run_all_scans()
            self.assertEqual([call.args[0][0]["id"] for call in send.call_args_list],
                             ["story-carbon", "story-other", "story-other"])
            records = json.loads((root / "data/discord_receipts.json").read_text(encoding="utf-8"))
            self.assertEqual(records["101"]["evidence_ids"], ["npm-old", "billing-new"])
            self.assertEqual(records["102"]["item_id"], "story-other")


class RegistryTests(unittest.TestCase):
    def test_unsupported_krypton_card_is_retired_not_future_sightings(self):
        from tracker.engine import _is_retired_card
        from tracker.extractor import infer_provider

        self.assertTrue(_is_retired_card({"id": "google-internal-registry-krypton", "scanner": "web-bundle-diff"}))
        self.assertFalse(_is_retired_card({"id": "web-bundle-aistudio-models-new", "scanner": "web-bundle-diff", "models": [{"id": "krypton"}]}))
        self.assertNotEqual(infer_provider("krypton")["slug"], "google")
        self.assertNotEqual(infer_provider("krypton-a")["slug"], "google")

    def test_krypton_story_does_not_invent_gemini_generation(self):
        from tracker.stories import build_stories

        card = {"id": "intel-krypton", "scanner": "devin-cli", "intelligence": True, "family": "krypton", "title": "krypton", "header": "NEW IDENTIFIER", "provider_slug": "unknown", "provider_name": "Unattributed", "event_label": "New identifier", "detected_at": datetime.now(timezone.utc).isoformat(), "models": [{"id": "krypton"}], "links": []}
        pricing = type("Pricing", (), {"lookup": lambda self, raw: ""})()
        story = build_stories([card], pricing_catalog=pricing)[0]
        self.assertNotEqual(story["title"], "Gemini 4 Krypton")
        self.assertEqual(story["provider_name"], "Unattributed")

    def test_cross_source_state_is_read_once_per_ingestion(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = ModelRegistryScanner(pathlib.Path(directory))
            scanner.source = "devin-cli"
            scanner.label = "CLI"
            records = {"first": {"file_sha256": "first"}, "second": {"file_sha256": "second"}}
            with patch("tracker.intelligence._read", return_value={}) as read:
                scanner._other_sightings(["first"], records)
                reads = read.call_count
                scanner._other_sightings(["second"], records)
                self.assertEqual(read.call_count, reads)

    @unittest.skipUnless(os.environ.get("MODEL_TRACKER_REPLAY") == "1", "Enable explicitly to replay large retained official artifacts")
    def test_real_historical_cli_artifacts_without_codename_hints(self):
        from tracker.intelligence import ROOT, STATE_DIR, _write

        state = _read(STATE_DIR / "devin-cli.json")
        self.assertTrue(state.get("builds"), "Historical CLI evidence is required for replay")
        known = {}
        discovered = {}
        for version, build in sorted(state["builds"].items(), key=lambda item: item[1]["published_at"]):
            paths = [ROOT / ".cache/intelligence" / (hashlib.sha256((build["url"] + sha + build.get("integrity", "")).encode()).hexdigest() + ".archive") for sha in ("", build["artifact_sha256"])]
            path = next((path for path in paths if path.is_file()), None)
            self.assertIsNotNone(path, "Checksum-matched official archive cache required")
            payload = path.read_bytes()
            verify_digest(payload, build["artifact_sha256"])
            registry = {}
            for member, content in archive_members(payload, build["url"].split("?", 1)[0]):
                registry.update(extract_registry(content, member))
            for base in registry_diff(known, registry):
                discovered.setdefault(base, version)
            known.update(registry)
        expected = {"hyperion": "3000.12.28", "cactus": "3000.12.28", "kraken": "3000.12.28", "claude-mythos-5-1": "3000.11.205", "gpt-5-6-sol-cyber-blue": "3000.11.3"}
        cases = [{"family": base, "expected_build": version, "observed_build": discovered.get(base), "passed": discovered.get(base) == version} for base, version in expected.items()]
        missing = sum(not case["passed"] for case in cases)
        _write(STATE_DIR / "regression_results.json", {"generated_at": datetime.now(timezone.utc).isoformat(), "cases_checked": len(cases), "missed": missing, "cases": cases, "basis": "Checksum-verified cached official CLI archives, generic extractor, chronological diffs; expected names supplied only after extraction", "unverified_historical_cases": ["frantic-ferret"], "synthetic_additional_cases": ["kimi-highspeed"]})
        self.assertEqual(missing, 0, cases)

    def test_registry_metadata_changes_are_not_new_models(self):
        changes = registry_diff({"known-model": {"metadata": {"capabilities": []}}}, {"known-model": {"metadata": {"capabilities": ["tools"]}}})
        self.assertEqual(changes["known-model"]["event_label"], "Registry update")

    def test_reconciliation_never_moves_latest_identity_backwards(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger = IdentityLedger(pathlib.Path(directory))
            records = {"model": {"provider": "google", "metadata": {}}}
            ledger.ingest("source", records, {"version": "new", "published_at": "2026-11-02"}, "new.json", "2026-11-03")
            ledger.ingest("source", records, {"version": "old", "published_at": "2026-11-01"}, "old.json", "2026-11-02")
            node = _read(pathlib.Path(directory) / "identities.json")["nodes"]["source:model"]
            self.assertEqual(node["first_seen"], "2026-11-01")
            self.assertEqual(node["build"], "new")

    def test_yaml_registry_and_no_constructor_execution(self):
        records = extract_registry(b'models:\n  unknown-model:\n    provider: google\n', "models.yaml")
        self.assertEqual(records["unknown-model"]["provider"], "google")
        import yaml

        with self.assertRaises(yaml.constructor.ConstructorError):
            extract_registry(b'!!python/object/apply:os.system ["exit"]', "models.yaml")

    def test_metrics_do_not_invent_misses_or_false_positive_rate(self):
        with tempfile.TemporaryDirectory() as directory:
            metrics = intelligence_metrics([], {"source": {"status": "failed", "stale": True}}, pathlib.Path(directory))
            self.assertIsNone(metrics["missed_discoveries"]["missed"])
            self.assertIsNone(metrics["false_positives"]["rate"])
            self.assertEqual(metrics["source_health"]["failed"], 1)

    def test_intelligence_x_draft_does_not_claim_a_release(self):
        from tracker.notifiers import build_intelligence_embed, build_x_post_text

        card = {"intelligence": True, "family": "hyperion", "build": "1", "build_label": "Devin CLI", "models": [{"id": "hyperion-low"}], "source_text": "https://static.devin.ai/a.tgz"}
        draft = build_x_post_text(card)
        self.assertIn("not a model launch", draft)
        self.assertNotIn("releases", draft)
        self.assertEqual(build_intelligence_embed(card)["fields"][0]["value"], draft)

    def test_identity_edges_require_explicit_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger = IdentityLedger(pathlib.Path(directory))
            records = extract_registry(json.dumps({"models": [{"id": "kimi-k3-1-highspeed"}, {"id": "kimi-k3.1-pro-highspeed"}, {"id": "hosted-id", "canonical_model_id": "lab/canonical-id"}]}).encode(), "models.json")
            ledger.ingest("source", records, {"version": "1", "published_at": "2026-11-01T00:00:00+00:00"}, "retained.json", "2026-11-02T00:00:00+00:00")
            state = _read(pathlib.Path(directory) / "identities.json")
            self.assertEqual(len(state["nodes"]), 3)
            self.assertEqual([edge["to"] for edge in state["edges"]], ["lab/canonical-id"])

    def test_candidates_remain_pending_and_do_not_establish_ownership(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger = IdentityLedger(pathlib.Path(directory))
            cards = [{"id": "lead", "scanner": "community-lead", "models": [{"id": "unknown"}], "detected_at": "2026-11-01"}]
            ledger.enqueue(cards)
            self.assertTrue(cards[0]["candidate_only"])
            self.assertEqual(cards[0]["confidence"]["attribution"]["level"], "unknown")
            self.assertEqual(ledger.summarize()["pending_candidates"], 1)

    def test_static_evidence_is_not_serving_availability(self):
        record = {"provider": "openai", "file_path": "tests/models.json", "metadata": {}}
        confidence = evidence_confidence([record], "New identifier")
        self.assertEqual(confidence["availability"]["level"], "unknown")
        self.assertEqual(confidence["attribution"]["level"], "medium")
        self.assertEqual(confidence["novelty"]["level"], "candidate")

    def test_structured_toml_model_keys_preserve_local_metadata(self):
        records = extract_registry(b'[models.unknown-model]\nprovider = "google"\n', "models.toml")
        self.assertEqual(records["unknown-model"]["provider"], "google")

    def test_full_catalog_includes_specialized_and_hosted_models(self):
        data = {"host": {"models": {"frantic-ferret": {"type": "decision", "canonical_model_id": "openai/frantic-ferret"}, "unknown-route": {"name": "Unknown"}}}}
        scanner = ModelsDevApiScanner()
        with patch("tracker.intelligence.fetch", return_value=json.dumps(data).encode()) as fetch:
            build = scanner.list_builds()[0]
            records, _, _ = scanner.get_registry(build)
        self.assertIn("?type=all", fetch.call_args.args[0])
        self.assertEqual(records["host/frantic-ferret"]["provider"], "openai")
        self.assertEqual(records["host/unknown-route"]["provider"], "unknown")

    def test_catalog_source_ids_come_from_filenames_and_base_model(self):
        output = io.BytesIO()
        import zipfile

        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("models-dev-sha/models/openai/frantic-ferret.toml", 'schema = 2\nname = "Frantic Ferret"')
            archive.writestr("models-dev-sha/providers/host/models/ferret-route.toml", 'schema = 2\nbase_model = "openai/frantic-ferret"')
        scanner = ModelsDevGitScanner()
        with patch("tracker.intelligence.fetch", return_value=output.getvalue()):
            records, _, _ = scanner.get_registry({"version": "sha", "url": "https://codeload.github.com/anomalyco/models.dev/zip/sha"})
        self.assertEqual(set(records), {"openai/frantic-ferret", "host/ferret-route"})
        self.assertEqual(records["host/ferret-route"]["provider"], "openai")
        self.assertEqual(records["host/ferret-route"]["canonical_id"], "openai/frantic-ferret")

    def test_unfamiliar_binary_family_is_one_event(self):
        identifiers = ["hyperion", "hyperion-minimal", "hyperion-low", "hyperion-medium", "hyperion-high"]
        registry = extract_registry("\0".join(identifiers).encode(), "bin/devin")
        self.assertEqual(set(registry), set(identifiers))
        self.assertEqual(list(registry_diff({}, registry)), ["hyperion"])
        self.assertTrue(all(record["provider"] == "unknown" for record in registry.values()))

    def test_rust_concatenated_identifiers_use_exact_lengths(self):
        identifiers = ["hyperion", "hyperion-minimal", "hyperion-low", "hyperion-medium", "hyperion-high", "claude-mythos-5-1"]
        table = "".join(identifiers).encode()
        payload = bytearray(1024)
        payload[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", payload, 40, 64)
        struct.pack_into("<HH", payload, 58, 64, 3)
        struct.pack_into("<IIQQQQIIQQ", payload, 128, 0, 1, 2, 0x1000, 256, len(table), 0, 0, 1, 0)
        struct.pack_into("<IIQQQQIIQQ", payload, 192, 0, 1, 3, 0x2000, 512, 16 * len(identifiers), 0, 0, 8, 0)
        payload[256:256 + len(table)] = table
        cursor = 0
        for index, identifier in enumerate(identifiers):
            struct.pack_into("<QQ", payload, 512 + index * 16, 0x1000 + cursor, len(identifier))
            cursor += len(identifier)
        registry = extract_registry(bytes(payload), "bin/devin")
        self.assertTrue(set(identifiers) <= set(registry))
        self.assertEqual(registry["hyperion-high"]["metadata"]["byte_length"], len("hyperion-high"))

    def test_optimized_rust_registry_without_descriptors(self):
        payload = b"gemini-3.5-flashhyperion-minimal\xffgemini-3.5-flash-minimalgemini-3.5-flash-lowgemini-3.5-flash-mediumgemini-3.5-flash-highhyperionhyperion-lowhyperion-mediumhyperion-highgemini-4-argon"
        registry = extract_registry(payload, "bin/devin")
        self.assertEqual({mid for mid in registry if mid.startswith("hyperion")}, {"hyperion", "hyperion-minimal", "hyperion-low", "hyperion-medium", "hyperion-high"})
        self.assertTrue(all(registry[mid]["provider"] == "unknown" for mid in registry if mid.startswith("hyperion")))

    def test_metadata_is_local_not_a_neighboring_provider(self):
        payload = {"models": [{"id": "unfamiliar-sun", "provider": "google"}, {"id": "unfamiliar-moon"}]}
        registry = extract_registry(json.dumps(payload).encode(), "registry.json")
        self.assertEqual(registry["unfamiliar-sun"]["provider"], "google")
        self.assertEqual(registry["unfamiliar-moon"]["provider"], "unknown")

    def test_js_model_field_and_false_positive_filter(self):
        registry = extract_registry(b'const item={modelId:"new-nebula"}; const x="request-high";', "bundle.js")
        self.assertEqual(set(registry), {"new-nebula"})

    def test_js_metadata_is_local_and_model_objects_are_discovered(self):
        payload = b'const models=[{id:"new-nebula",provider:"google"},{modelId:"other-nebula"}];'
        registry = extract_registry(payload, "bundle.js")
        self.assertEqual(registry["new-nebula"]["provider"], "google")
        self.assertEqual(registry["other-nebula"]["provider"], "unknown")

    def test_only_new_variants_after_baseline(self):
        old = {"hyperion": {}, "hyperion-low": {}}
        new = {**old, "hyperion-high": {}}
        self.assertEqual(registry_diff(old, new), {"hyperion": {"event_label": "New variant", "identifiers": ["hyperion-high"]}})
        self.assertEqual(registry_diff(new, new), {})
        self.assertEqual(list(registry_diff(old, {**new, "hyperion-high-fast": {}})), ["hyperion"])

    def test_missed_discovery_family_regressions(self):
        for base in ("hyperion", "cactus", "kraken", "gpt-cyber-blue"):
            identifiers = [base + "-" + effort for effort in ("minimal", "low", "medium", "high", "xhigh", "max", "none")]
            registry = extract_registry("\0".join(identifiers).encode(), "bin/devin")
            self.assertEqual(set(registry), set(identifiers))
            self.assertEqual(list(registry_diff({}, registry)), [base])
        self.assertNotEqual(family("kimi-k3-1-highspeed"), family("kimi-k3.1-pro-highspeed"))
        payload = b'model_id:"claude-mythos-5-1";model_id:"frantic-ferret";model_id:"kimi-k3.1-pro-highspeed"'
        self.assertEqual(set(extract_registry(payload, "registry.js")), {"claude-mythos-5-1", "frantic-ferret", "kimi-k3.1-pro-highspeed"})

    def test_report_only_uses_earliest_retained_snapshot_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            scanner = ModelRegistryScanner(root)
            scanner.source = "devin-cli"
            build = {"version": "1", "url": "https://static.devin.ai/a.tgz", "published_at": "2026-10-01T00:00:00Z", "manifest_url": "https://static.devin.ai/manifest.json"}
            registry = extract_registry(b'modelId:"unfamiliar-sun"', "r.js")
            scanner.ingest(build, registry, "a" * 64, "verified", history=True)
            scanner.ingest({**build, "version": "2", "published_at": "2026-11-01T00:00:00Z"}, registry, "b" * 64, "verified", history=True)
            with patch("tracker.intelligence.fetch", side_effect=AssertionError("network should not run")):
                report = historical_backfill(root, report_only=True)
            entry = report["sources"]["devin-cli"]["families"]["unfamiliar-sun"]["identifiers"][0]
            self.assertEqual(entry["build"], "1")
            self.assertIn("a" * 64, entry["evidence_path"])
            self.assertEqual(report["sources"]["devin-desktop"]["status"], "failed")

    def test_checksum_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            verify_digest(b"corrupted", "0" * 64)

    def make_tar(self, name, content=b"data"):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
        return output.getvalue()

    def test_archive_path_traversal_rejected(self):
        with self.assertRaises(ValueError):
            list(archive_members(self.make_tar("../../bundle.js"), "build.tar.gz"))

    def test_archive_budget_and_no_execution(self):
        payload = self.make_tar("bin/devin", b"hyperion-low\0hyperion-high")
        self.assertEqual(len(list(archive_members(payload, "build.tar.gz"))), 1)
        with patch("tracker.intelligence.MAX_EXPANDED", 1):
            with self.assertRaises(ValueError):
                list(archive_members(payload, "build.tar.gz"))
            self.assertEqual(len(list(archive_members(payload, "build.tar.gz", expanded_limit=128))), 1)

    def test_only_allowlisted_https_sources(self):
        for url in ("http://static.devin.ai/a", "https://evil.example/a", "https://static.devin.ai:444/a"):
            with self.assertRaises(ValueError):
                _trusted_url(url)

    def test_manifest_build_ahead_of_npm_is_not_skipped(self):
        from unittest.mock import MagicMock

        manifest = {"version": "3000.12.99", "platforms": {"x86_64-unknown-linux": {"url": "https://static.devin.ai/new.tgz", "sha256": "a" * 64}}}
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value.headers = {"Last-Modified": "Mon, 09 Nov 2026 12:00:00 GMT"}
        with patch("tracker.intelligence.fetch", side_effect=[json.dumps(manifest).encode(), b'{"versions":{},"time":{}}']), patch("tracker.intelligence.urllib.request.build_opener", return_value=opener):
            builds = DevinCliScanner().list_builds()
        self.assertEqual(builds[0]["version"], "3000.12.99")
        self.assertEqual(builds[0]["published_at"], "2026-11-09T12:00:00+00:00")

    def test_desktop_release_association(self):
        builds = desktop_builds("## 3.12.28\nNovember 7, 2026\n[Linux](https://static.devin.ai/desktop/3.12.28/linux-x64.tar.gz)\n## 3.11.1\nOctober 1, 2026\n[Linux](https://static.devin.ai/desktop/3.11.1/linux-x64.tar.gz)")
        self.assertEqual([build["version"] for build in builds], ["3.11.1", "3.12.28"])
        self.assertTrue(builds[1]["published_at"].startswith("2026-11-07"))

    def test_desktop_embedded_mdx_release_literals(self):
        code = 'children:[_jsx(Update,{label:`v3.12.28`,description:`November 7, 2026`,children:_jsx(Release,{linuxX64:`https://windsurf-stable.codeiumdata.com/linux-x64/stable/hash/Devin-linux-x64-3.12.28.tar.gz`})}),_jsx(Update,{label:`v3.11.238`,description:`October 30, 2026`,children:_jsx(Release,{linuxX64:`https://windsurf-stable.codeiumdata.com/linux-x64/stable/old/Devin-linux-x64-3.11.238.tar.gz`})})]'
        page = '<html><script type="application/json">' + json.dumps({"page": {"mdx": {"code": code}}}) + '</script></html>'
        builds = desktop_builds(page)
        self.assertEqual([build["version"] for build in builds], ["3.11.238", "3.12.28"])
        self.assertEqual(builds[1]["sha256"], "")

    def test_durable_evidence_seed_and_reappearance(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = ModelRegistryScanner(pathlib.Path(directory))
            scanner.source = "devin-cli"
            scanner.label = "Devin CLI"
            build = {"version": "1", "url": "https://static.devin.ai/one.tgz", "published_at": "2026-10-01T00:00:00Z", "manifest_url": "https://static.devin.ai/manifest.json"}
            registry = extract_registry(b'modelId:"unfamiliar-sun"', "registry.js")
            events = scanner.ingest(build, registry, "a" * 64, "verified")
            self.assertTrue(events[0]["backfill"])
            self.assertTrue((pathlib.Path(directory) / "evidence/devin-cli" / ("a" * 64 + ".json.gz")).exists())
            next_build = {**build, "version": "2", "published_at": datetime.now(timezone.utc).isoformat()}
            added = extract_registry(b'modelId:"unfamiliar-moon"', "registry.js")
            events = scanner.ingest(next_build, added, "b" * 64, "verified")
            self.assertFalse(events[0]["backfill"])
            self.assertEqual(events[0]["event_label"], "New identifier")
            self.assertEqual(scanner.ingest({**next_build, "version": "3"}, registry, "c" * 64, "verified"), [])
            state = json.loads((pathlib.Path(directory) / "devin-cli.json").read_text())
            self.assertIn("a" * 64, state["known"]["unfamiliar-sun"]["first_seen_evidence_path"])

    def test_bad_evidence_write_never_advances_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = ModelRegistryScanner(pathlib.Path(directory))
            scanner.source = "devin-cli"
            with patch("tracker.intelligence._write", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    scanner.ingest({"version": "1", "url": "https://static.devin.ai/a.tgz", "published_at": "2026-11-08T00:00:00Z"}, {}, "a" * 64, "verified")
            self.assertFalse((pathlib.Path(directory) / "devin-cli.json").exists())

    def test_compaction_preserves_evidence_and_updates_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "evidence/devin-cli/old.json"
            path.parent.mkdir(parents=True)
            snapshot = {"artifact_sha256": "a" * 64, "registry": {"unfamiliar-sun": {"provider": "unknown"}}}
            path.write_text(json.dumps(snapshot))
            (root / "devin-cli.json").write_text(json.dumps({"builds": {"1": {"evidence_path": "evidence/devin-cli/old.json"}}, "events": [{"evidence_path": "data/intelligence/evidence/devin-cli/old.json"}]}))
            self.assertEqual(compact_evidence(root), 1)
            self.assertFalse(path.exists())
            self.assertEqual(_read(path.with_suffix(".json.gz")), snapshot)
            state = _read(root / "devin-cli.json")
            self.assertTrue(state["builds"]["1"]["evidence_path"].endswith(".json.gz"))
            self.assertTrue(state["events"][0]["evidence_path"].endswith(".json.gz"))

    def test_cross_source_sightings_not_repackaged_same_file(self):
        with tempfile.TemporaryDirectory() as directory:
            build = {"version": "1", "url": "https://static.devin.ai/a.tgz", "published_at": datetime.now(timezone.utc).isoformat(), "manifest_url": "https://static.devin.ai/manifest.json"}
            registry = extract_registry(b'modelId:"unfamiliar-sun"', "registry.js")
            registry["unfamiliar-sun"]["file_sha256"] = "a" * 64
            first = ModelRegistryScanner(pathlib.Path(directory))
            first.source = "devin-cli"
            first.ingest(build, registry, "a" * 64, "verified")
            second = ModelRegistryScanner(pathlib.Path(directory))
            second.source = "devin-desktop"
            events = second.ingest(build, registry, "b" * 64, "verified")
            self.assertEqual(events[0]["sightings"], [])
            registry = extract_registry(b'modelId:"unfamiliar-sun"; modelId:"unfamiliar-moon"', "registry.js")
            registry["unfamiliar-sun"]["file_sha256"] = "c" * 64
            third = ModelRegistryScanner(pathlib.Path(directory))
            third.source = "litellm-intelligence"
            events = third.ingest(build, registry, "c" * 64, "verified")
            event = next(event for event in events if event["family"] == "unfamiliar-sun")
            self.assertEqual(event["event_label"], "Multiple sightings")

    def test_old_build_discovered_today_is_backfill(self):
        with tempfile.TemporaryDirectory() as directory:
            scanner = ModelRegistryScanner(pathlib.Path(directory))
            scanner.source = "devin-cli"
            build = {"version": "1", "url": "https://static.devin.ai/a.tgz", "published_at": datetime.now(timezone.utc).isoformat(), "manifest_url": "https://static.devin.ai/manifest.json"}
            scanner.ingest(build, extract_registry(b'modelId:"old-name"', "r.js"), "a" * 64, "verified")
            old = {**build, "version": "2", "published_at": (datetime.now(timezone.utc) - timedelta(days=4)).isoformat()}
            events = scanner.ingest(old, extract_registry(b'modelId:"new-name"', "r.js"), "b" * 64, "verified")
            self.assertTrue(events[0]["backfill"])

    def test_story_family_and_attribution_are_not_inferred(self):
        from tracker.stories import build_stories

        card = {"id": "intel-a", "scanner": "devin-cli", "intelligence": True, "family": "hyperion", "title": "hyperion", "header": "NEW IDENTIFIER · MULTI-PROVIDER", "provider_slug": "unknown", "provider_name": "Unattributed", "event_label": "New identifier", "detected_at": datetime.now(timezone.utc).isoformat(), "models": [{"id": "hyperion-low"}, {"id": "hyperion-high"}], "links": []}
        story = build_stories([card], pricing_catalog=type("Pricing", (), {"lookup": lambda self, raw: ""})())[0]
        self.assertEqual(story["id"], "story-hyperion")
        self.assertEqual(story["provider_name"], "Unattributed")
        self.assertEqual(story["kind"], "unverified")
        self.assertEqual(story["event_label"], "New identifier")

    def test_public_model_addition_is_registry_update(self):
        cards = [{"event_label": "New identifier", "family": "known-model", "models": [{"id": "known-model"}]}]
        self.assertEqual(classify_known(cards, ["openai/known-model"])[0]["event_label"], "Registry update")

    def test_failed_alert_retries_and_missing_evidence_blocks(self):
        from tracker.engine import TrackerEngine

        engine = TrackerEngine()
        card = {"id": "intel-a", "first_seen": datetime.now(timezone.utc).isoformat(), "evidence_path": "tests/test_intelligence.py", "evidence_retained": True, "artifact_sha256": "a" * 64}
        with tempfile.TemporaryDirectory() as directory, patch("tracker.engine.DATA_DIR", pathlib.Path(directory)), patch.object(engine, "load_seen_ids", return_value=set()), patch.object(engine, "save_seen_ids") as save, patch("tracker.engine._load_json", return_value={"artifact_sha256": "a" * 64}), patch("tracker.engine.send_discord_webhook", side_effect=[{}, {"intel-a": "101"}]) as send:
            engine.notify_intelligence([card])
            save.assert_not_called()
            self.assertNotIn("discord_alerted_at", card)
            engine.notify_intelligence([card])
            self.assertEqual(send.call_count, 2)
            save.assert_called_once_with({"intel-alert-intel-a"})
            self.assertGreaterEqual(card["discord_alerted_at"], card["first_seen"])
            records = json.loads((pathlib.Path(directory) / "discord_receipts.json").read_text(encoding="utf-8"))
            self.assertEqual(records["101"]["artifact_sha256"], card["artifact_sha256"])
        with patch.object(engine, "load_seen_ids", return_value=set()), patch("tracker.engine.send_discord_webhook") as send:
            engine.notify_intelligence([{**card, "evidence_path": "missing-evidence.json"}])
            send.assert_not_called()
        with patch.object(engine, "load_seen_ids", return_value=set()), patch(
            "tracker.engine._load_json", return_value={"artifact_sha256": card["artifact_sha256"]}
        ), patch.object(engine, "save_seen_ids"), patch("tracker.engine.send_discord_webhook") as send:
            engine.notify_intelligence([{**card, "skip_discord": True}])
            send.assert_not_called()

    def test_engine_publishes_grouped_intelligence_and_failed_source_health(self):
        from tracker.engine import TrackerEngine

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = pathlib.Path(directory)
            engine = TrackerEngine()
            scanner = ModelRegistryScanner(root / "data/intelligence")
            scanner.source = "devin-cli"
            scanner.label = "Devin CLI"
            build = {"version": "1", "url": "https://static.devin.ai/a.tgz", "published_at": datetime.now(timezone.utc).isoformat(), "manifest_url": "https://static.devin.ai/manifest.json"}
            cards = scanner.ingest(build, extract_registry(b"hyperion-low\0hyperion-high", "bin/devin"), "a" * 64, "verified")
            for card in cards:
                card["backfill"] = False
            for name, path in {"ROOT_DIR": root, "DATA_DIR": root / "data", "DOCS_DATA_DIR": root / "docs/data", "FEED_FILE": root / "data/feed.json", "DOCS_FEED_FILE": root / "docs/data/feed.json", "SEEN_FILE": root / "data/seen_ids.json", "SCANNER_RUNS_FILE": root / "cache/runs.json"}.items():
                stack.enter_context(patch("tracker.engine." + name, path))
            for source in engine.intelligence_scanners:
                stack.enter_context(patch.object(source, "scan", return_value=cards if source.source == "devin-cli" else []))
            desktop = next(source for source in engine.intelligence_scanners if source.source == "devin-desktop")
            desktop_scan = stack.enter_context(patch.object(desktop, "scan", side_effect=RuntimeError("unavailable")))
            for attribute in ("ag_scanner", "ag_ide_scanner", "ag_cli_scanner", "ag_acp_scanner", "cli_insights_scanner", "npm_scanner", "kimi_router_scanner", "docs_scanner", "arena_scanner", "hf_scanner", "high_alpha_scanner", "openai_spec_scanner"):
                stack.enter_context(patch.object(getattr(engine, attribute), "scan", return_value=[]))
            stack.enter_context(patch("tracker.engine._public_names_snapshot", return_value=[]))
            stack.enter_context(patch("tracker.engine.novelty.get_catalog", return_value=None))
            pricing = type("Pricing", (), {"lookup": lambda self, raw: ""})()
            stack.enter_context(patch("tracker.engine.pricing_mod.get_pricing_catalog", return_value=pricing))
            stack.enter_context(patch("tracker.engine.pricing_mod.enrich_cards_with_pricing"))
            stack.enter_context(patch("tracker.engine.send_discord_webhook", return_value=True))
            def deliver_early(pending, *args, **kwargs):
                if pending:
                    desktop_scan.assert_not_called()
                    pending[0]["discord_alerted_at"] = datetime.now(timezone.utc).isoformat()

            notify = stack.enter_context(patch.object(engine, "notify_intelligence", side_effect=deliver_early))
            feed = engine.run_all_scans()
            self.assertEqual(len(feed["stories"]), 1)
            self.assertEqual(feed["stories"][0]["id"], "story-hyperion")
            self.assertEqual(feed["intelligence_status"]["devin-desktop"]["status"], "failed")
            self.assertTrue((root / "docs/data/feed.json").exists())
            sent = [call.args[0][0] for call in notify.call_args_list if call.args[0]]
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0]["event_label"], "New identifier")
            self.assertLessEqual(feed["cards"][0]["tracker_observed_at"], feed["cards"][0]["discord_alerted_at"])
            self.assertLessEqual(feed["cards"][0]["discord_alerted_at"], feed["scan_completed_at"])


class AntigravityAcpTests(unittest.TestCase):
    def test_python_par_fallback_extracts_catalog_and_fails_closed(self) -> None:
        from tracker.scanners import AntigravityAcpScanner

        scanner = AntigravityAcpScanner()
        meta = {
            "url": "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-1.5.0-darwin-arm64.zip",
            "zip_size": 100401185,
            "last_modified": "Wed, 11 Nov 2026 17:49:08 GMT",
            "etag": "abc",
            "detected_at": "2026-11-11T17:49:08+00:00",
        }
        payload = (
            b'DEFAULT_MODEL_METADATA_MAP = {\n'
            b'    **_thinking_family("gemini-4-carbon", "Gemini 4 Carbon", []),\n'
            b'    **_thinking_family("gemini-4-argon", "Gemini 4 Argon", []),\n'
            b'}\n'
            b'model = "gemini-decision-eap"\n'
        )
        snap = scanner._extract_python_par_snapshot("1.5.0", meta, payload)
        self.assertIsNotNone(snap)
        self.assertEqual(snap["catalog_mode"], "python-par")
        self.assertIn("gemini-4-carbon", snap["models"])
        self.assertIn("gemini-4-argon", snap["models"])
        self.assertIn("gemini-decision-eap", snap["models"])
        self.assertIsNone(scanner._extract_python_par_snapshot("1.5.0", meta, b"unrelated binary"))


class IdeBuildDiffTests(unittest.TestCase):
    def test_ide_blob_extractor_skips_harness_prose_and_backslash_truncated_slugs(self) -> None:
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        blob = (
            b'Without the flag, models on the `gpt-5p6-codex` harness get `only` while the '
            b'`cli-gpt6-scripted-tools-only` Unleash flag is active.\n'
            b'find_file_by_namswe-1p5-thinkinggpt-5p4-persiste\\\\\\\\\n'
            b'{"id": "gpt-6-astra", "name": "GPT-6 Astra"}\n'
            b'"silicon-2-low" "silicon-2-medium" "silicon-2-high" "silicon-2-xhigh"\n'
        )
        found = scanner._extract_ide_blob_models(blob)
        self.assertNotIn("gpt-5p6-codex", found)
        self.assertNotIn("gpt-5p4-persiste", found)
        self.assertIn("gpt-6-astra", found)
        self.assertIn("silicon-2-low", found)
        self.assertIn("silicon-2-xhigh", found)

    def test_bootstrap_backfill_events_do_not_bloat_live_scan_feed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            scanner = ModelsDevApiScanner(root)
            catalog = {"host": {"models": {f"model-{i}": {"name": f"Model {i}"} for i in range(50)}}}
            with patch("tracker.intelligence.fetch", return_value=json.dumps(catalog).encode()):
                first = scanner.scan()
            self.assertEqual(first, [])
            state = _read(root / "models-dev-api.json")
            self.assertEqual(state["events"], [])
            self.assertEqual(len(state["known"]), 50)
            catalog["host"]["models"]["new-frontier-1"] = {"name": "New Frontier 1"}
            with patch("tracker.intelligence.fetch", return_value=json.dumps(catalog).encode()):
                second = scanner.scan()
            self.assertEqual(len(second), 1)
            self.assertEqual(second[0]["models"][0]["id"], "host/new-frontier-1")
            self.assertFalse(second[0]["backfill"])

    def test_opaque_quota_hashes_do_not_misclassify_as_moonshot_or_openai(self) -> None:
        from tracker.extractor import infer_provider

        self.assertNotEqual(infer_provider("k3p9mfl8q2")["slug"], "kimi")
        self.assertNotEqual(infer_provider("o3kpjw07gm")["slug"], "openai")
        self.assertNotEqual(infer_provider("o5wk9grrjt")["slug"], "openai")
        self.assertEqual(infer_provider("k3-pro")["slug"], "kimi")
        self.assertEqual(infer_provider("kimi-k3")["slug"], "kimi")
        self.assertEqual(infer_provider("o3-mini")["slug"], "openai")

    def test_new_quota_service_baselines_quietly_and_attributes_gemini_api_to_google(self) -> None:
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {
            "vertex_ai_quotas": {
                "seen_base_models": ["gemini-4-argon"],
                "current_live_models": ["gemini-4-argon"],
                "last_source_mode": "serviceusage-quotas-api",
                "seeded_services": ["aiplatform.googleapis.com"],
            }
        }

        def fake_json(url, timeout=20, extra_headers=None):
            if "aiplatform.googleapis.com" in url:
                return {"metrics": [{"limits": [{"quotaBuckets": [{"dimensions": {"base_model": "gemini-4-argon"}}]}]}]}
            if "generativelanguage.googleapis.com" in url:
                return {"metrics": [{"limits": [{"quotaBuckets": [{"dimensions": {"model": m}} for m in gen_models]}]}]}
            return {}

        gen_models = ["chat-bard", "7s9d0xhwo8", "k3p9mfl8q2"]
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "proj")), patch("tracker.scanners._http_get_json", side_effect=fake_json), patch("tracker.scanners._http_get_text", return_value=""):
            cards, changed = scanner._scan_vertex_ai_quotas(baselines, set())
        self.assertEqual(cards, [])
        self.assertTrue(changed)
        self.assertIn("generativelanguage.googleapis.com", baselines["vertex_ai_quotas"]["seeded_services"])

        gen_models = ["chat-bard", "7s9d0xhwo8", "k3p9mfl8q2", "k3x9new001", "gdm-eval-model-next"]
        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "proj")), patch("tracker.scanners._http_get_json", side_effect=fake_json), patch("tracker.scanners._http_get_text", return_value=""):
            cards, changed = scanner._scan_vertex_ai_quotas(baselines, set())
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["provider_slug"], "google")
        self.assertEqual(cards[0]["build_label"], "Gemini API Quotas")
        self.assertEqual({m["id"] for m in cards[0]["models"]}, {"k3x9new001", "gdm-eval-model-next"})


class OldModelAndAlertRegressionTests(unittest.TestCase):
    def test_strip_variants_preserves_tier_named_version_and_strips_short_long(self) -> None:
        from tracker import novelty

        self.assertEqual(novelty.strip_variants(novelty.normalize("mistral-medium-3")), "mistral-medium-3")
        self.assertEqual(novelty.strip_variants(novelty.normalize("gemini-3.1-pro-preview-short")), "gemini-3-1-pro")
        self.assertEqual(novelty.strip_variants(novelty.normalize("gemini-3-pro-long")), "gemini-3-pro")
        self.assertEqual(novelty.strip_variants(novelty.normalize("gpt-6-preview-2")), "gpt-6")

        catalog = novelty.ReleasedCatalog.from_models_dev(
            {
                "mistral": {
                    "models": {
                        "mistral-medium-3": {"release_date": "2025-05-07"},
                    }
                }
            }
        )
        det = datetime(2026, 11, 18, tzinfo=timezone.utc)
        self.assertIsNotNone(novelty.is_old_model("edenai/mistralai/mistral-medium-3", det, catalog))

    def test_legacy_model_ids_cover_gemini_3_and_3_1_and_llama_3_3_without_blocking_active_3_8(self) -> None:
        from tracker.extractor import is_legacy_model_id

        for legacy_id in (
            "llama-3.3-70b-instruct",
            "edenai/meta-llama/llama-3.3-70b-instruct",
            "us.meta.llama3-3-70b-instruct-v1:0",
            "gemini-3-pro-short",
            "gemini-3-pro-long",
            "gemini-3.1-pro-preview-short",
            "gemini-3.1-pro-preview-long",
            "google/gemini-3.1-pro-preview",
            "gemini-3-flash-live",
            "gemini-3-paid-one",
            "gemini-for",
            "gemini-pro-agent",
            "gpt-5p4-persiste",
        ):
            with self.subTest(legacy_id=legacy_id):
                self.assertTrue(is_legacy_model_id(legacy_id))

        for active_id in (
            "gemini-3.5-flash",
            "gemini-3.8-flash",
            "gemini-4-argon",
            "gemini-4-pro",
            "gpt-6.2-astra",
            "gpt-5-6-sol-cyber-blue",
            "paper-volcano",
        ):
            with self.subTest(active_id=active_id):
                self.assertFalse(is_legacy_model_id(active_id))

    def test_novelty_apply_filters_old_models_from_intelligence_cards_and_keeps_new_models(self) -> None:
        from tracker import novelty

        catalog = novelty.ReleasedCatalog.from_models_dev(
            {
                "provider": {
                    "models": {
                        "llama-3.3-70b-instruct": {"release_date": "2024-12-06"},
                        "qwen3-235b-a22b-instruct-2507": {"release_date": "2025-07-21"},
                        "gpt-oss-120b": {"release_date": "2025-08-05"},
                        "deepseek-v4-flash": {"release_date": "2026-04-23"},
                        "mistral-medium-3": {"release_date": "2025-05-07"},
                        "glm-5.3-flash": {"release_date": "2026-08-26"},
                    }
                }
            }
        )
        now_iso = "2026-11-18T07:00:00+00:00"
        old_cards = [
            {
                "id": f"intel-old-{idx}",
                "scanner": "models-dev-api",
                "intelligence": True,
                "detected_at": now_iso,
                "title": mid,
                "models": [{"id": mid, "name": mid}],
            }
            for idx, mid in enumerate(
                [
                    "edenai/meta-llama/llama-3.3-70b-instruct",
                    "edenai/qwen/qwen3-235b-a22b-instruct-2507",
                    "kilo/openai/gpt-oss-120b",
                    "kilo/deepseek/deepseek-v4-flash-0731",
                    "edenai/mistralai/mistral-medium-3",
                    "openrouter/z-ai/glm-5.3-flash:free",
                ]
            )
        ]
        mixed_card = {
            "id": "intel-mixed",
            "scanner": "models-dev-api",
            "intelligence": True,
            "detected_at": now_iso,
            "title": "edenai/qwen/qwen3-235b-a22b-instruct-2507",
            "models": [
                {"id": "edenai/qwen/qwen3-235b-a22b-instruct-2507", "name": "Qwen3"},
                {"id": "openai/gpt-6.2-astra", "name": "GPT-6.2 Astra"},
            ],
            "registry_evidence": [
                {"id": "edenai/qwen/qwen3-235b-a22b-instruct-2507"},
                {"id": "openai/gpt-6.2-astra"},
            ],
        }
        kept = novelty.apply([*old_cards, mixed_card], catalog)
        self.assertEqual([c["id"] for c in kept], ["intel-mixed"])
        self.assertEqual([m["id"] for m in kept[0]["models"]], ["openai/gpt-6.2-astra"])
        self.assertEqual([r["id"] for r in kept[0]["registry_evidence"]], ["openai/gpt-6.2-astra"])
        self.assertNotIn("codenames", kept[0])

    def test_aggregator_scanners_skip_old_release_dates_and_community_tunes(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            api_scanner = ModelsDevApiScanner(root)
            seed_catalog = {"openai": {"models": {"seed-model": {"name": "Seed", "release_date": "2026-11-15"}}}}
            with patch("tracker.intelligence.fetch", return_value=json.dumps(seed_catalog).encode()):
                self.assertEqual(api_scanner.scan(), [])

            updated_catalog = {
                "openai": {
                    "models": {
                        "seed-model": {"name": "Seed", "release_date": "2026-11-15"},
                        "gpt-6.2-astra": {"name": "GPT-6.2 Astra"},
                    }
                },
                "edenai": {
                    "models": {
                        "qwen/qwen3-235b-a22b-instruct-2507": {"name": "Qwen3", "release_date": "2025-07-21"},
                        "deepseek/deepseek-v4-flash-0731": {"name": "DeepSeek V4 Flash", "release_date": "2026-04-23"},
                    }
                },
                "venice": {
                    "models": {
                        "gemma-4-uncensored": {"name": "Gemma 4 Uncensored"},
                    }
                },
            }
            with patch("tracker.intelligence.fetch", return_value=json.dumps(updated_catalog).encode()):
                events = api_scanner.scan()
            self.assertEqual([m["id"] for e in events for m in e["models"]], ["openai/gpt-6.2-astra"])

            git_buf = io.BytesIO()
            with zipfile.ZipFile(git_buf, "w") as zf:
                zf.writestr("models-dev-sha/models/mistralai/mistral-medium-3.toml", 'name = "Mistral Medium 3"\nrelease_date = "2025-05-07"\n')
                zf.writestr("models-dev-sha/providers/edenai/models/mistral-route.toml", 'name = "Mistral Medium 3"\nbase_model = "mistralai/mistral-medium-3"\n')
                zf.writestr("models-dev-sha/providers/venice/models/gemma-4-uncensored.toml", 'name = "Gemma 4 Uncensored"\n')
            git_scanner = ModelsDevGitScanner(root)
            with patch("tracker.intelligence.fetch", return_value=git_buf.getvalue()):
                records, _, _ = git_scanner.get_registry({"version": "sha", "url": "https://codeload.github.com/anomalyco/models.dev/zip/sha"})
            self.assertNotIn("venice/gemma-4-uncensored", records)
            self.assertEqual(records["edenai/mistral-route"]["metadata"]["release_date"], "2025-05-07")

    def test_aggregator_echo_chamber_and_reseller_routes_do_not_promote_multiple_sightings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            now_iso = datetime.now(timezone.utc).isoformat()
            build = {"version": "1", "url": "https://models.dev/api.json?type=all", "published_at": now_iso, "manifest_url": "https://models.dev/api.json?type=all"}

            mdev = ModelsDevApiScanner(root)
            mdev.ingest(build, {"openai/seed": {"provider": "openai", "metadata": {}, "file_sha256": "s1"}}, "1" * 64, "ok", history=True)
            mdev.ingest(
                {**build, "version": "2"},
                {
                    "openai/seed": {"provider": "openai", "metadata": {}, "file_sha256": "s1"},
                    "openai/gpt-6.2-astra": {"provider": "openai", "metadata": {}, "file_sha256": "a1"},
                },
                "2" * 64,
                "ok",
            )

            litellm = ModelRegistryScanner(root)
            litellm.source = "litellm-intelligence"
            litellm.registry_only = True
            litellm.ingest(build, {"openai/seed": {"provider": "openai", "metadata": {}, "file_sha256": "l0"}}, "3" * 64, "ok", history=True)
            echo_events = litellm.ingest(
                {**build, "version": "2"},
                {
                    "openai/seed": {"provider": "openai", "metadata": {}, "file_sha256": "l0"},
                    "openai/gpt-6.2-astra": {"provider": "openai", "metadata": {}, "file_sha256": "l1"},
                },
                "4" * 64,
                "ok",
            )
            self.assertEqual(echo_events[0]["event_label"], "Registry update")

            devin = ModelRegistryScanner(root)
            devin.source = "devin-cli"
            devin.ingest(build, {"gpt-6.2-astra": {"provider": "openai", "metadata": {}, "file_sha256": "d1"}}, "5" * 64, "ok")

            reseller_events = mdev.ingest(
                {**build, "version": "3"},
                {
                    "openai/seed": {"provider": "openai", "metadata": {}, "file_sha256": "s1"},
                    "openai/gpt-6.2-astra": {"provider": "openai", "metadata": {}, "file_sha256": "a1"},
                    "kilo/gpt-6.2-astra": {"provider": "openai", "metadata": {}, "file_sha256": "a2"},
                },
                "6" * 64,
                "ok",
            )
            self.assertEqual(reseller_events[0]["event_label"], "Registry update")

        downgraded = classify_known(
            [{"event_label": "Multiple sightings", "family": "qwen3-coder-30b-a3b-instruct", "models": [{"id": "edenai/qwen/qwen3-coder-30b-a3b-instruct"}]}],
            ["qwen/qwen3-coder-30b-a3b-instruct"],
        )
        self.assertEqual(downgraded[0]["event_label"], "Registry update")
        self.assertTrue(downgraded[0]["registry_update"])
        self.assertTrue(downgraded[0]["models"][0]["registry_update"])

    def test_billing_sku_regex_and_scanner_reject_paid_one_free_short_long_and_legacy_skus(self) -> None:
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        baselines = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-argon"], "sku_counts": {"gemini-4-argon": 1}}}
        skus = [
            {"skuId": "1", "rawDescription": "Generate content maps grounding gemini 4 paid one"},
            {"skuId": "2", "rawDescription": "Generate content web search query gemini 3 paid one"},
            {"skuId": "3", "rawDescription": "Generate content search grounding gemini 4 free"},
            {"skuId": "4", "rawDescription": "Gemini 3 Pro Short Input Text"},
            {"skuId": "5", "rawDescription": "Gemini 3 Pro Long Output Text"},
            {"skuId": "6", "rawDescription": "Gemini 3.1 Pro Preview Short Input Text"},
            {"skuId": "7", "rawDescription": "Gemini 3.1 Pro Preview Long Output Text"},
            {"skuId": "8", "rawDescription": "Bidi generate content Gemini 3 Flash Live"},
            {"skuId": "9", "rawDescription": "Gemini 4 Pro Short Input Text"},
            {"skuId": "10", "rawDescription": "Gemini 4 with Google Maps Grounding"},
        ]
        self.assertEqual(HighAlphaLeakChannelsScanner._BILLING_SKU_MODEL_RE.findall("Gemini 4 with Google Maps Grounding"), [])
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=skus):
            cards, changed = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertTrue(changed)
        self.assertEqual([m["id"] for c in cards for m in c["models"]], ["gemini-4-pro"])

    def test_ide_blob_and_engine_strip_battery_charging_and_concatenated_swe_slugs(self) -> None:
        from tracker.scanners import HighAlphaLeakChannelsScanner

        scanner = HighAlphaLeakChannelsScanner()
        blob = (
            b'"battery-charging-low" "battery-charging-medium" "battery-charging-high"\n'
            b'gpt-5p4-persisteswe-1p5-thinking\n'
            b'claude-mythos-5-1-thinking-high\n'
        )
        found = scanner._extract_ide_blob_models(blob)
        self.assertEqual(found, {"claude-mythos-5-1-thinking-high"})

    def test_litellm_scanners_do_not_turn_registry_sightings_into_releases(self) -> None:
        from tracker.stories import build_stories

        now = datetime.fromisoformat("2026-11-18T12:00:00+00:00")
        pricing = type("Pricing", (), {"lookup": lambda self, raw: ""})()
        legacy = {
            "id": "litellm-diff-b6ed8142",
            "scanner": "litellm",
            "detected_at": "2026-11-16T23:37:28+00:00",
            "models": [{"id": "together_ai/Qwen/Qwen4-Max", "released_on": "2026-11-16"}],
        }
        pinned = {
            "id": "intel-0168494f83bc205d16de",
            "scanner": "litellm-intelligence",
            "intelligence": True,
            "detected_at": "2026-11-18T08:49:00+00:00",
            "models": [{"id": "Qwen4-Max", "released_on": "2026-11-16"}],
        }
        stories = build_stories([legacy, pinned], now=now, pricing_catalog=pricing)
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["kind"], "registry")
        self.assertEqual(stories[0]["released_on"], "2026-11-16")

        document = dict(pinned, id="provider-doc", scanner="provider-openapi", intelligence=False)
        stories = build_stories([legacy, pinned, document], now=now, pricing_catalog=pricing)
        self.assertEqual(len(stories), 1)
        self.assertNotEqual(stories[0]["kind"], "release")
        launch = dict(pinned, id="router-listing", scanner="openrouter", intelligence=False)
        stories = build_stories([legacy, pinned, document, launch], now=now, pricing_catalog=pricing)
        self.assertEqual(stories[0]["kind"], "release")

    def test_stories_merge_dotted_vendor_families_and_discord_never_double_alerts_or_spams_registry(self) -> None:
        from tracker.engine import TrackerEngine, _is_retired_card
        from tracker.stories import build_stories

        now_iso = datetime.now(timezone.utc).isoformat()
        pricing = type("Pricing", (), {"lookup": lambda self, raw: ""})()
        astra_cards = [
            {
                "id": f"intel-astra-{idx}",
                "scanner": "litellm-intelligence",
                "intelligence": True,
                "family": fam,
                "title": fam,
                "header": "REGISTRY UPDATE · MULTI-PROVIDER",
                "provider_slug": "openai",
                "provider_name": "OpenAI",
                "event_label": "Registry update",
                "registry_update": True,
                "detected_at": now_iso,
                "models": [{"id": fam, "name": fam, "registry_update": True}],
                "links": [],
            }
            for idx, fam in enumerate(("gpt-6.2-astra", "openai.gpt-6.2-astra", "global.openai.gpt-6.2-astra", "us.openai.gpt-6.2-astra"))
        ]
        merged = build_stories(astra_cards, pricing_catalog=pricing)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["id"], "story-gpt-6-2-astra")
        self.assertEqual(merged[0]["kind"], "registry")

        for retired_cid in (
            "intel-849bd7f7e59226f36a5b",
            "intel-0d1d9285fcbfe948f976",
            "cloud-billing-vertex-3a71508b",
            "cloud-billing-vertex-cee49b6c",
            "devin-cli-3000.13.4-3000.14.30821-openai",
            "ag-acp-1.4.4-1.4.5-diff",
        ):
            self.assertTrue(_is_retired_card({"id": retired_cid}))

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            from tracker.intelligence import _write

            root = pathlib.Path(directory)
            (root / "data").mkdir()
            ev_rel = "data/intelligence/evidence/devin-cli/" + ("f" * 64) + ".json.gz"
            ev_file = root / ev_rel
            _write(
                ev_file,
                {
                    "artifact_sha256": "f" * 64,
                    "source": "devin-cli",
                    "build": {"version": "1", "published_at": now_iso},
                    "observed_at": now_iso,
                    "registry": {"paper-volcano-high": {"provider": "unknown"}},
                },
            )

            windsurf_card = {
                "id": "windsurf-stable-3.13.4-3.14.30819",
                "scanner": "ide-build-diff",
                "header": "WINDSURF IDE BUILD DIFF",
                "title": "Windsurf: battery-charging-high",
                "detected_at": now_iso,
                "models": [
                    {"id": "battery-charging-low", "name": "Battery Charging (Low)"},
                    {"id": "battery-charging-medium", "name": "Battery Charging (Medium)"},
                    {"id": "battery-charging-high", "name": "Battery Charging (High)"},
                    {"id": "claude-mythos-5-1-high", "name": "Claude Mythos 5.1 (High)"},
                ],
                "links": [],
            }
            (root / "data/feed.json").write_text(json.dumps({"stories": [], "cards": [windsurf_card]}), encoding="utf-8")
            (root / "data/seen_ids.json").write_text(
                json.dumps(
                    [
                        "alerts:evidence:v1",
                        "story-seed",
                        "windsurf-stable-3.13.4-3.14.30819",
                        "story-claude-mythos-5-1",
                        "story-claude-mythos-5-1#evidence:windsurf-stable-3.13.4-3.14.30819",
                        "story-claude-mythos-5-1#model:claude-mythos-5-1-high",
                    ]
                ),
                encoding="utf-8",
            )

            new_intel_card = {
                "id": "intel-volcano-new",
                "scanner": "devin-cli",
                "intelligence": True,
                "family": "paper-volcano",
                "title": "paper-volcano",
                "header": "NEW IDENTIFIER · MULTI-PROVIDER",
                "provider_slug": "unknown",
                "provider_name": "Unattributed",
                "event_label": "New identifier",
                "detected_at": now_iso,
                "first_seen": now_iso,
                "evidence_path": ev_rel,
                "evidence_retained": True,
                "artifact_sha256": "f" * 64,
                "models": [{"id": "paper-volcano-high", "name": "paper-volcano-high"}],
                "links": [],
            }
            reg_intel_card = {
                "id": "intel-reg-sync",
                "scanner": "models-dev-api",
                "intelligence": True,
                "family": "gpt-6.2-astra",
                "title": "gpt-6.2-astra",
                "header": "REGISTRY UPDATE · MULTI-PROVIDER",
                "provider_slug": "openai",
                "provider_name": "OpenAI",
                "event_label": "Registry update",
                "registry_update": True,
                "detected_at": now_iso,
                "first_seen": now_iso,
                "evidence_path": ev_rel,
                "evidence_retained": True,
                "artifact_sha256": "f" * 64,
                "models": [{"id": "openrouter/openai/gpt-6.2-astra", "name": "openrouter/openai/gpt-6.2-astra", "registry_update": True}],
                "links": [],
            }

            engine = TrackerEngine()
            for name, path in {
                "ROOT_DIR": root,
                "DATA_DIR": root / "data",
                "DOCS_DATA_DIR": root / "docs/data",
                "FEED_FILE": root / "data/feed.json",
                "DOCS_FEED_FILE": root / "docs/data/feed.json",
                "SEEN_FILE": root / "data/seen_ids.json",
                "SCANNER_RUNS_FILE": root / "cache/runs.json",
            }.items():
                stack.enter_context(patch("tracker.engine." + name, path))
            for src in engine.intelligence_scanners:
                if src.source == "devin-cli":
                    stack.enter_context(patch.object(src, "scan", return_value=[new_intel_card]))
                elif src.source == "models-dev-api":
                    stack.enter_context(patch.object(src, "scan", return_value=[reg_intel_card]))
                else:
                    stack.enter_context(patch.object(src, "scan", return_value=[]))
            for attr in ("ag_scanner", "ag_ide_scanner", "ag_cli_scanner", "ag_acp_scanner", "cli_insights_scanner", "npm_scanner", "kimi_router_scanner", "docs_scanner", "arena_scanner", "hf_scanner", "high_alpha_scanner", "openai_spec_scanner"):
                stack.enter_context(patch.object(getattr(engine, attr), "scan", return_value=[]))
            stack.enter_context(patch("tracker.engine._public_names_snapshot", return_value=[]))
            stack.enter_context(patch("tracker.engine.novelty.get_catalog", return_value=None))
            stack.enter_context(patch("tracker.engine.pricing_mod.get_pricing_catalog", return_value=pricing))
            stack.enter_context(patch("tracker.engine.pricing_mod.enrich_cards_with_pricing"))
            send = stack.enter_context(patch("tracker.engine.send_discord_webhook", return_value={"intel-volcano-new": "101"}))
            stack.enter_context(patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://example.invalid/webhook"}))

            feed = engine.run_all_scans()
            story_ids = {s["id"] for s in feed["stories"]}
            self.assertNotIn("story-battery-charging", story_ids)
            self.assertIn("story-claude-mythos-5-1", story_ids)
            self.assertIn("story-paper-volcano", story_ids)
            # Exactly 1 Discord call total (notify_intelligence on intel-volcano-new; 0 on reg_intel_card; 0 duplicate notify_stories)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(send.call_args_list[0].args[0][0]["id"], "intel-volcano-new")


if __name__ == "__main__":
    unittest.main()