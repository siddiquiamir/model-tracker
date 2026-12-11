from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import io
import json
import os
import pathlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import xml.etree.ElementTree as ET


class Phase1ScannerFixTests(unittest.TestCase):
    def test_live_api_cohere_fast_lane_cooldown_and_429_backoff(self) -> None:
        from tracker import scanners as sc_mod

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines = {"live_provider_api_models": {"cohere": ["command-a-03-2025"]}}
        env = {"COHERE_API_KEY": "cohere-test-key"}

        # 1. fast_only=True skips Cohere without any network call
        with patch.dict(os.environ, env, clear=True), \
             patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("Cohere must skip on fast lane")):
            cards, changed = scanner._scan_live_provider_apis(baselines, fast_only=True)
        self.assertEqual((cards, changed), ([], False))
        self.assertEqual(scanner.source_health["live-api-cohere"]["status"], "skipped")
        self.assertIsNone(scanner.source_health["live-api-cohere"]["last_success"])
        self.assertEqual(scanner.source_health["live-api-cohere"]["reason"], "cooldown")

        # 2. Full scan polls Cohere once and records live_provider_api_last_checked["cohere"]
        with patch.dict(os.environ, env, clear=True), \
             patch.object(sc_mod, "_http_get_json", return_value={"models": [{"name": "command-a-03-2025"}, {"name": "command-next-preview"}]}) as fetch:
            cards, changed = scanner._scan_live_provider_apis(baselines, fast_only=False)
        self.assertTrue(changed)
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(cards[0]["models"][0]["id"], "command-next-preview")
        self.assertIn("evidence_diff", cards[0])
        self.assertIn("cohere", baselines["live_provider_api_last_checked"])
        last_success = scanner.source_health["live-api-cohere"]["last_success"]

        # 3. Second full scan immediately after hits 900s cooldown -> 0 network calls
        with patch.dict(os.environ, env, clear=True), \
             patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("Cohere cooldown should prevent immediate repoll")):
            cards2, _ = scanner._scan_live_provider_apis(baselines, fast_only=False)
        self.assertEqual(cards2, [])
        self.assertEqual(scanner.source_health["live-api-cohere"]["reason"], "cooldown")
        self.assertEqual(scanner.source_health["live-api-cohere"]["checked_at"], last_success)
        self.assertEqual(scanner.source_health["live-api-cohere"]["last_success"], last_success)

        # 4. HTTP 429 records Retry-After backoff and blocks next poll
        baselines["live_provider_api_last_checked"]["cohere"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        err_429 = urllib.error.HTTPError("https://api.cohere.com/v1/models", 429, "Too Many Requests", {"Retry-After": "600"}, None)
        try:
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(sc_mod, "_http_get_json", side_effect=err_429):
                cards_429, ch_429 = scanner._scan_live_provider_apis(baselines, fast_only=False)
            self.assertEqual(cards_429, [])
            self.assertTrue(ch_429)
            self.assertIn("cohere", baselines["live_provider_api_backoff_until"])
            self.assertEqual(scanner.source_health["live-api-cohere"]["status"], "failed")
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("Backoff must suppress request")):
                scanner._scan_live_provider_apis(baselines, fast_only=False)
            self.assertEqual(scanner.source_health["live-api-cohere"]["reason"], "rate_limit_cooldown")
        finally:
            err_429.close()

    def test_artificial_analysis_403_browser_fallback_and_backoff(self) -> None:
        from tracker import scanners as sc_mod

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        rows = [
            {
                "slug": f"m-{i}",
                "name": f"Model {i}",
                "model_creator": {"name": "OpenAI"},
                "evaluations": {"artificial_analysis_intelligence_index": 70.0 - i},
            }
            for i in range(15)
        ]
        err_403 = urllib.error.HTTPError("https://artificialanalysis.ai/api/v2/data/llms/models", 403, "Forbidden", {}, None)
        try:
            baselines: dict = {}
            with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-key"}, clear=False), \
                 patch.object(sc_mod, "_http_get_json", side_effect=err_403), \
                 patch.object(sc_mod, "_http_get_json_browser", return_value={"intelligence_index_version": 5, "data": rows}) as browser_fetch:
                cards, changed = scanner._scan_artificial_analysis(baselines)
            self.assertTrue(changed)
            self.assertEqual(cards, [])
            self.assertEqual(browser_fetch.call_count, 1)
            self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "ok")
            self.assertEqual(len(baselines["artificial_analysis_top20"]), 15)

            # Both urllib and browser fallback failing with 403 persists 30-min backoff
            baselines_fail: dict = {}
            with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-key"}, clear=False), \
                 patch.object(sc_mod, "_http_get_json", side_effect=err_403), \
                 patch.object(sc_mod, "_http_get_json_browser", side_effect=err_403):
                cards_f, ch_f = scanner._scan_artificial_analysis(baselines_fail)
            self.assertEqual(cards_f, [])
            self.assertTrue(ch_f)
            self.assertIn("aa_last_checked", baselines_fail)
            self.assertEqual(scanner.source_health["artificial-analysis"]["reason"], "HTTPError (HTTP 403)")
        finally:
            err_403.close()

    def test_devin_cli_empty_registry_build_preserves_known_and_reports_ok(self) -> None:
        from tracker.intelligence import DevinCliScanner, ModelRegistryScanner, extract_registry, _read

        buf = io.BytesIO()
        binary_blob = b"stripped-devin-cli-binary-no-static-models-" + (b"x" * 256)
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("package/bin/devin")
            ti.size = len(binary_blob)
            tf.addfile(ti, io.BytesIO(binary_blob))
        tgz = buf.getvalue()
        digest = hashlib.sha256(tgz).hexdigest()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            # Generic ModelRegistryScanner must still fail closed on empty registry
            generic = ModelRegistryScanner(root)
            generic.source = "other-cli"
            with patch("tracker.intelligence.fetch", return_value=tgz):
                with self.assertRaises(ValueError):
                    generic.get_registry({"version": "1.0.0", "url": "https://registry.npmjs.org/other.tgz", "sha256": digest})

            # Seed prior known identifier, then ingest newer empty-registry build via DevinCliScanner
            devin = DevinCliScanner(root)
            old_build = {
                "version": "3000.12.28",
                "url": "https://static.devin.ai/old.tgz",
                "published_at": "2026-11-10T00:00:00+00:00",
                "manifest_url": "https://registry.npmjs.org/devin",
            }
            devin.ingest(old_build, extract_registry(b'modelId:"hyperion-low"', "r.js"), "a" * 64, "verified", history=True)

            new_build = {
                "version": "3000.16.16",
                "url": "https://registry.npmjs.org/devin/-/devin-3000.16.16-linux-x64.tgz",
                "published_at": "2026-12-05T00:00:00+00:00",
                "manifest_url": "https://registry.npmjs.org/devin",
                "sha256": digest,
            }
            with patch.object(devin, "list_builds", return_value=[old_build, new_build]), \
                 patch("tracker.intelligence.fetch", return_value=tgz) as fetch_mock:
                events = devin.scan()
                self.assertEqual(fetch_mock.call_count, 1)
                self.assertEqual(devin.status["status"], "ok")
                self.assertEqual(devin.status["latest_build"], "3000.16.16")
                self.assertIn("no static embedded model table", devin.status.get("note", ""))
                state = _read(root / "devin-cli.json")
                self.assertIn("hyperion-low", state["known"])
                self.assertTrue(state["builds"]["3000.16.16"]["empty_registry"])
                self.assertEqual(events, [])

                # Second scan skips re-downloading already ingested 3000.16.16 build
                events2 = devin.scan()
                self.assertEqual(fetch_mock.call_count, 1)
                self.assertEqual(events2, [])


class Phase2ExpansionAndDiffTests(unittest.TestCase):
    def test_hf_expanded_orgs_org_listing_flip_and_evidence_diff(self) -> None:
        from tracker import scanners as sc_mod

        orgs = {o[0] for o in sc_mod.HuggingFaceOpenSourceScanner.WATCHED_ORGS}
        self.assertTrue({"cloudflare", "NousResearch", "Lightricks", "thinkingmachines", "BAAI"} <= orgs)

        scanner = sc_mod.HuggingFaceOpenSourceScanner()
        now = datetime.now(timezone.utc)
        old_created = (now - timedelta(days=5)).isoformat()
        with tempfile.TemporaryDirectory() as tmpdir:
            bl_file = pathlib.Path(tmpdir) / "source_baselines.json"
            bl_file.write_text(json.dumps({
                "hf_last_checked_at": (now - timedelta(minutes=10)).isoformat(),
                "hf_seen_repos_v2": {"moonshotai": ["moonshotai/seed-repo"]},
            }), encoding="utf-8")
            listings = {
                "moonshotai": {
                    "moonshotai/seed-repo": {"id": "moonshotai/seed-repo", "createdAt": old_created},
                    "moonshotai/Kimi-K4-Preview": {"id": "moonshotai/Kimi-K4-Preview", "createdAt": old_created, "pipeline_tag": "text-generation"},
                }
            }
            with patch.object(sc_mod, "BASELINES_FILE", bl_file), \
                 patch.object(scanner, "_is_existing_hf_mirror", return_value=False), \
                 patch.object(scanner, "_list_org_repos", side_effect=lambda org: listings.get(org, {})):
                cards = scanner.scan()
        self.assertEqual(len(cards), 1)
        c = cards[0]
        self.assertTrue(c["org_listing_flip"])
        self.assertIn("prior_absent_at", c)
        self.assertIn("+ repo: moonshotai/Kimi-K4-Preview", c["evidence_diff"])

    def test_new_keyless_scanners_seed_silently_and_emit_diffs(self) -> None:
        from tracker import scanners as sc_mod

        scanner = sc_mod.HighAlphaLeakChannelsScanner()

        # 1. Docker Hub tags: first run seeds silently; second run catches model tag
        bl_docker: dict = {}
        with patch.object(sc_mod, "_http_get_json", return_value={"results": [{"name": "v0.11.0"}, {"name": "latest"}]}):
            c0, ch0 = scanner._scan_docker_hub_tags(bl_docker, set())
        self.assertEqual(c0, [])
        self.assertTrue(ch0)
        bl_docker.pop("docker_hub_last_checked", None)
        with patch.object(sc_mod, "_http_get_json", return_value={"results": [{"name": "v0.11.0"}, {"name": "qwen4-max-fp8"}]}):
            c1, _ = scanner._scan_docker_hub_tags(bl_docker, set())
        self.assertEqual(len(c1), 2)
        self.assertEqual(c1[0]["scanner"], "docker-hub")
        self.assertIn("+ tag: qwen4-max-fp8", c1[0]["evidence_diff"])

        # 2. Cloud Model Catalogs (Azure Foundry Retail Prices + AWS Bedrock): seed silently, then detect new
        bl_cloud: dict = {}
        az_rows_1 = {
            "Items": [{"productName": "Azure OpenAI GPT6", "skuName": f"6-m{i} Inp Gl"} for i in range(6)],
            "NextPageLink": None,
        }
        bed_json_1 = json.dumps({"products": {f"sku{i}": {"attributes": {"model": f"Model {i}"}} for i in range(6)}}).encode()
        with patch.object(sc_mod, "_http_get_json", return_value=az_rows_1), \
             patch.object(sc_mod, "_http_get_bytes", return_value=bed_json_1):
            c0, _ = scanner._scan_cloud_model_catalogs(bl_cloud, set())
        self.assertEqual(c0, [])
        self.assertIn("cloud_catalog_azure_foundry", bl_cloud)
        self.assertIn("cloud_catalog_bedrock", bl_cloud)
        expired = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        bl_cloud["cloud_catalog_azure_last_checked"] = expired
        bl_cloud["cloud_catalog_bedrock_last_checked"] = expired
        az_rows_2 = {
            "Items": [
                *az_rows_1["Items"],
                {"productName": "Azure OpenAI GPT6", "skuName": "6.2-astra Inp Gl"},
            ],
            "NextPageLink": None,
        }
        bed_json_2 = json.dumps({"products": {
            **{f"sku{i}": {"attributes": {"model": f"Model {i}"}} for i in range(6)},
            "sku_new": {"attributes": {"model": "Claude Mythos 5.1"}},
        }}).encode()
        with patch.object(sc_mod, "_http_get_json", return_value=az_rows_2), \
             patch.object(sc_mod, "_http_get_bytes", return_value=bed_json_2):
            c1, _ = scanner._scan_cloud_model_catalogs(bl_cloud, set())
        self.assertEqual(len(c1), 2)
        self.assertEqual({c["scanner"] for c in c1}, {"cloud-catalog"})
        self.assertTrue(all("prior_absent_at" in c and "evidence_diff" in c for c in c1))

        # Independent cooldown check: Azure failure must not be masked by Bedrock success on subsequent cycle
        bl_split: dict = {}
        with patch.object(sc_mod, "_http_get_json", side_effect=ValueError("bad azure json")), \
             patch.object(sc_mod, "_http_get_bytes", return_value=bed_json_1):
            scanner._scan_cloud_model_catalogs(bl_split, set())
        self.assertEqual(scanner.source_health["cloud-catalog-azure"]["status"], "failed")
        self.assertEqual(scanner.source_health["cloud-catalog-bedrock"]["status"], "ok")
        self.assertNotIn("cloud_catalog_azure_last_checked", bl_split)
        # Immediately re-run: Bedrock skips on cooldown (0 _http_get_bytes calls), Azure retries and succeeds
        with patch.object(sc_mod, "_http_get_json", return_value=az_rows_1) as az_fetch, \
             patch.object(sc_mod, "_http_get_bytes", side_effect=AssertionError("Bedrock cooldown must hold")):
            c_retry, _ = scanner._scan_cloud_model_catalogs(bl_split, set())
        self.assertEqual(c_retry, [])
        self.assertEqual(az_fetch.call_count, 1)
        self.assertEqual(scanner.source_health["cloud-catalog-azure"]["status"], "ok")
        self.assertIn("cloud_catalog_azure_foundry", bl_split)

        # 3. Media labs + SWE-bench: seed silently, then emit only new entries
        bl_mb: dict = {}
        with patch.object(sc_mod, "_http_get_text", return_value="flux-1-pro recraftv3 ray-2 ideogram-v3"), \
             patch.object(sc_mod, "_http_get_json", return_value={"leaderboards": [{"name": "Verified", "results": [{"name": "gpt-5.1"}]}]}):
            c0, _ = scanner._scan_media_labs_and_benchmarks(bl_mb, set())
        self.assertEqual(c0, [])
        bl_mb.pop("media_bench_last_checked", None)
        with patch.object(sc_mod, "_http_get_text", return_value="flux-1-pro flux-2-ultra recraftv3 ray-2 ideogram-v3"), \
             patch.object(sc_mod, "_http_get_json", return_value={"leaderboards": [{"name": "Verified", "results": [{"name": "claude-mythos-5-1"}]}]}):
            c1, _ = scanner._scan_media_labs_and_benchmarks(bl_mb, set())
        scanners_hit = {c["scanner"] for c in c1}
        self.assertEqual(scanners_hit, {"media-labs", "benchmark-radar"})
        sb_card = next(c for c in c1 if c["scanner"] == "benchmark-radar")
        self.assertTrue(sb_card["is_benchmark"])

        # 4. Lab Newsrooms RSS/Atom: seed silently, filter out non-model policy posts
        bl_rss: dict = {}
        rss_1 = '<rss><channel><item><title>AI Safety Principles</title><link>https://openai.com/index/safety</link></item></channel></rss>'
        with patch.object(sc_mod, "_http_get_text", return_value=rss_1):
            c0, _ = scanner._scan_lab_newsrooms(bl_rss)
        self.assertEqual(c0, [])
        bl_rss.pop("newsroom_last_checked", None)
        rss_2 = (
            '<rss><channel>'
            '<item><title>AI Governance Update</title><link>https://openai.com/index/gov</link></item>'
            '<item><title>Introducing GPT-6.2</title><link>https://openai.com/index/gpt-6-2</link><pubDate>Sun, 06 Dec 2026 00:00:00 GMT</pubDate></item>'
            '</channel></rss>'
        )
        with patch.object(sc_mod, "_http_get_text", return_value=rss_2):
            c1, _ = scanner._scan_lab_newsrooms(bl_rss)
        self.assertEqual(len(c1), 3)  # same mock XML matches all 3 newsroom feeds on step 2
        self.assertTrue(all(c["scanner"] == "newsroom-rss" for c in c1))
        self.assertTrue(all("gpt-6.2" in c["models"][0]["id"] for c in c1))

    def test_http_helpers_decompress_gzip_for_newsroom_rss(self) -> None:
        from tracker import scanners as sc_mod

        class _FakeResp:
            def __init__(self, body: bytes, headers=None) -> None:
                self._body = body
                self.headers = headers

            def read(self) -> bytes:
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args) -> None:
                return None

        rss_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<rss version="2.0"><channel><item>'
            '<title>Introducing Gemini 3 Ultra</title>'
            '<link>https://deepmind.google/blog/gemini-3-ultra/</link>'
            '</item></channel></rss>'
        ).encode("utf-8")
        gz_rss = gzip.compress(rss_xml)
        with patch.object(sc_mod.urllib.request, "urlopen", return_value=_FakeResp(gz_rss, {"Content-Encoding": "gzip"})):
            decoded_xml = sc_mod._http_get_text("https://deepmind.google/blog/rss.xml")
        root = ET.fromstring(decoded_xml.strip())
        self.assertEqual(root.findtext(".//item/title"), "Introducing Gemini 3 Ultra")

        gz_json = gzip.compress(b'{"ok": true, "count": 2}')
        with patch.object(sc_mod.urllib.request, "urlopen", return_value=_FakeResp(gz_json, None)):
            decoded_json = sc_mod._http_get_json("https://example.invalid/catalog.json")
        self.assertEqual(decoded_json, {"ok": True, "count": 2})

    def test_engine_pr_scanner_ignores_source_file_paths_like_chat_rs(self) -> None:
        from tracker import engine as eng_mod, scanners as sc_mod

        self.assertIn("engine-pr-sgl-project_sglang-55763", eng_mod.RETIRED_CARD_IDS)
        self.assertIn("engine-pr-vllm-project_vllm-71965", eng_mod.RETIRED_CARD_IDS)

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines = {"engine_seen_prs": {"sgl-project/sglang": [1]}}

        def _fake_prs(url: str, **kwargs):
            if "sgl-project/sglang/pulls" not in url:
                return []
            return [
                {
                    "number": 55764,
                    "state": "open",
                    "title": "[Feat] Add support for Qwen4-Next-72B",
                    "body": (
                        "Touches sgl-model-gateway/src/protocols/openai/chat.rs and google/config.toml "
                        "to onboard https://huggingface.co/Qwen/Qwen4-Next-72B/tree/main"
                    ),
                    "html_url": "https://github.com/sgl-project/sglang/pull/55764",
                    "created_at": "2026-12-06T09:30:00Z",
                },
                {
                    "number": 55763,
                    "state": "open",
                    "title": "[Feat] rust: Add Beam support to sglang-processor and sglang-server",
                    "body": "Refactors sgl-model-gateway/src/protocols/openai/chat.rs, openai/chat.rs, and nvidia/model.p",
                    "html_url": "https://github.com/sgl-project/sglang/pull/55763",
                    "created_at": "2026-12-06T09:24:11Z",
                },
            ]

        with patch.object(sc_mod, "_http_get_json", side_effect=_fake_prs), \
             patch.object(scanner, "_hf_repo_public_since", return_value=False):
            cards, changed = scanner._scan_inference_engine_prs(baselines, set())

        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["id"], "engine-pr-sgl-project_sglang-55764")
        self.assertEqual([m["id"] for m in cards[0]["models"]], ["Qwen/Qwen4-Next-72B"])

    def test_openrouter_metadata_diff_confirmed_removal_and_discord_skip(self) -> None:
        from tracker import engine as eng_mod, novelty as nov_mod, pricing as pr_mod, scanners as sc_mod
        from tracker.stories import build_stories

        scanner = sc_mod.KimiCodeAndRouterScanner()
        now_ts = int(__import__("time").time())
        base_models = [
            {
                "id": f"vendor/model-{i}",
                "name": f"Model {i}",
                "created": now_ts - 86400 * 30,
                "context_length": 128000,
                "pricing": {"prompt": "0.000001", "completion": "0.000004"},
            }
            for i in range(60)
        ]
        # Seed initial snapshot cleanly
        baselines: dict = {
            "openrouter_models_v2": [m["id"] for m in base_models],
            "openrouter_all_modalities_seeded": True,
        }
        with patch.object(sc_mod, "_http_get_json", side_effect=[{"data": base_models}, {"data": []}]):
            c0 = scanner._scan_openrouter(baselines, "2026-12-06T01:00:00+00:00")
        self.assertEqual(c0, [])

        # Truncated response (<85%) must NOT emit removals
        with patch.object(sc_mod, "_http_get_json", side_effect=[{"data": base_models[:50]}, {"data": []}]):
            c_trunc = scanner._scan_openrouter(baselines, "2026-12-06T01:05:00+00:00")
        self.assertEqual(c_trunc, [])

        # Update model-0 context length & drop model-1 (1st miss -> no removal yet)
        step2 = [dict(m) for m in base_models if m["id"] != "vendor/model-1"]
        step2[0]["context_length"] = 256000
        with patch.object(sc_mod, "_http_get_json", side_effect=[{"data": step2}, {"data": []}]):
            c2 = scanner._scan_openrouter(baselines, "2026-12-06T01:10:00+00:00")
        self.assertEqual(len(c2), 1)
        self.assertEqual(c2[0]["scanner"], "openrouter-diff")
        self.assertTrue(c2[0]["is_metadata_diff"])
        self.assertTrue(c2[0]["skip_discord"])
        self.assertIn("- context_length: 128,000", c2[0]["evidence_diff"])
        self.assertIn("+ context_length: 256,000", c2[0]["evidence_diff"])

        # 2nd consecutive miss for vendor/model-1 does NOT emit noisy OpenRouter removal cards
        with patch.object(sc_mod, "_http_get_json", side_effect=[{"data": step2}, {"data": []}]):
            c3 = scanner._scan_openrouter(baselines, "2026-12-06T01:15:00+00:00")
        self.assertEqual(c3, [])

        # Spec diff card still survives novelty.apply() even when catalog has old dates
        cat = nov_mod.ReleasedCatalog({"vendor-model-0": "2025-01-01", "vendor-model-1": "2025-01-01"})
        kept = nov_mod.apply([c2[0]], cat)
        self.assertEqual(len(kept), 1)

        # Build stories -> diff- story marked skip_discord
        stories = build_stories(kept, catalog=cat, pricing_catalog=pr_mod.PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["group"].split("-")[0], "diff")
        self.assertTrue(stories[0]["skip_discord"])

        # Engine must NOT call send_discord_webhook for skip_discord / is_metadata_diff stories
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = pathlib.Path(tmp)
            (root / "data").mkdir()
            (root / "data/seen_ids.json").write_text('["alerts:evidence:v1","seed-id"]', encoding="utf-8")
            engine = eng_mod.TrackerEngine()
            engine.intelligence_scanners = []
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
            for attr in ("ag_scanner", "ag_ide_scanner", "ag_cli_scanner", "ag_acp_scanner", "cli_insights_scanner", "npm_scanner", "docs_scanner", "arena_scanner", "hf_scanner", "high_alpha_scanner", "openai_spec_scanner"):
                stack.enter_context(patch.object(getattr(engine, attr), "scan", return_value=[]))
            stale_removal = {
                "id": "openrouter-removed-vendor_model-1-deadbeef",
                "scanner": "openrouter-removal",
                "is_removal": True,
                "models": [{"id": "vendor/model-1", "name": "Model 1"}],
            }
            stack.enter_context(patch.object(engine.kimi_router_scanner, "scan", return_value=[c2[0], stale_removal]))
            stack.enter_context(patch("tracker.engine._public_names_snapshot", return_value=[]))
            stack.enter_context(patch("tracker.engine.novelty.get_catalog", return_value=cat))
            stack.enter_context(patch("tracker.engine.pricing_mod.get_pricing_catalog", return_value=pr_mod.PricingCatalog({})))
            stack.enter_context(patch("tracker.engine.pricing_mod.enrich_cards_with_pricing"))
            send = stack.enter_context(patch("tracker.engine.send_discord_webhook", return_value=True))
            stack.enter_context(patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://example.invalid/webhook"}))

            feed = engine.run_all_scans()
            send.assert_not_called()
            self.assertEqual(len(feed["stories"]), 1)
            # Phase 3 check inside engine: syndication feeds were generated under root / "docs"
            self.assertTrue((root / "docs/feed.xml").exists())
            self.assertTrue((root / "docs/feed.json").exists())


class Phase3SyndicationFeedTests(unittest.TestCase):
    def test_write_syndication_feeds_generates_valid_atom_json_and_per_lab_feeds(self) -> None:
        from tracker.feeds import write_syndication_feeds

        payload = {
            "generated_at": "2026-12-06T03:00:00+00:00",
            "scan_completed_at": "2026-12-06T03:00:05+00:00",
            "github_user": "statswire",
            "stories": [
                {
                    "id": "story-gpt-6-2-astra",
                    "group": "gpt-6-2-astra",
                    "kind": "leak",
                    "open_weights": False,
                    "title": "GPT-6.2 Astra & <Preview>",
                    "provider_slug": "openai",
                    "provider_name": "OpenAI",
                    "detected_at": "2026-12-06T02:55:00+00:00",
                    "updated_at": "2026-12-06T02:59:00+00:00",
                    "first_source": "Live Provider API",
                    "lead": "2 h before OpenRouter",
                    "context_length": 256000,
                    "pricing": "$2 / $8 per 1M",
                    "prior_absent_at": "2026-12-06T02:50:00+00:00",
                    "models": [{"id": "gpt-6.2-astra", "name": "GPT-6.2 Astra"}],
                    "sources": [{"label": "Live Provider API", "scanner": "live-api-diff", "detected_at": "2026-12-06T02:55:00+00:00", "url": "https://platform.openai.com/docs/models"}],
                    "evidence_diffs": [{"source": "Live Provider API", "diff": "+ id: gpt-6.2-astra"}],
                },
                {
                    "id": "story-routine-litellm",
                    "group": "litellm-registry-openai-1",
                    "kind": "registry",
                    "title": "Routine Registry Update",
                    "provider_slug": "openai",
                    "provider_name": "OpenAI",
                    "detected_at": "2026-12-06T02:00:00+00:00",
                    "updated_at": "2026-12-06T02:00:00+00:00",
                    "models": [{"id": "old-model"}],
                    "sources": [],
                },
                {
                    "id": "story-removed-vendor",
                    "group": "removed-qwen-test",
                    "kind": "registry",
                    "is_removal": True,
                    "title": "Removed OpenRouter Model: qwen/qwen-test",
                    "provider_slug": "qwen",
                    "provider_name": "Qwen",
                    "detected_at": "2026-12-06T02:30:00+00:00",
                    "updated_at": "2026-12-06T02:30:00+00:00",
                    "models": [{"id": "qwen/qwen-test"}],
                    "sources": [{"label": "OpenRouter Removal", "scanner": "openrouter-removal", "detected_at": "2026-12-06T02:30:00+00:00", "url": "https://openrouter.ai/api/v1/models"}],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir = pathlib.Path(tmp)
            index = write_syndication_feeds(payload, docs_dir)
            self.assertEqual(index["global"]["count"], 2)  # excludes routine non-removal registry update

            atom_root = ET.fromstring((docs_dir / "feed.xml").read_text(encoding="utf-8"))
            ns = {"a": "http://www.w3.org/2005/Atom"}
            entries = atom_root.findall("a:entry", ns)
            self.assertEqual(len(entries), 2)
            self.assertIn("GPT-6.2 Astra & <Preview>", entries[0].findtext("a:title", namespaces=ns))

            jf = json.loads((docs_dir / "feed.json").read_text(encoding="utf-8"))
            self.assertEqual(jf["version"], "https://jsonfeed.org/version/1.1")
            self.assertEqual(jf["home_page_url"], "https://statswire.github.io/modelpulse/")
            self.assertEqual(len(jf["items"]), 2)
            self.assertEqual(jf["items"][0]["_modelpulse"]["prior_absent_at"], "2026-12-06T02:50:00+00:00")

            openai_atom = ET.fromstring((docs_dir / "feeds/openai.xml").read_text(encoding="utf-8"))
            self.assertEqual(len(openai_atom.findall("a:entry", ns)), 1)
            qwen_atom = ET.fromstring((docs_dir / "feeds/qwen.xml").read_text(encoding="utf-8"))
            self.assertEqual(len(qwen_atom.findall("a:entry", ns)), 1)
            self.assertTrue((docs_dir / "feeds/index.json").is_file())

    def test_vercel_gateway_extracts_pricing_cached_input_context_and_propagates_to_story(self) -> None:
        from tracker import notifiers as nf_mod, pricing as pr_mod, scanners as sc_mod
        from tracker.stories import build_stories

        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines = {
            "vercel_gateway_models": ["openai/gpt-4o"],
            "mdev_recent_canonical": {"minimaxm4": today_str},
            "mdev_provider_discoveries_last_checked": datetime.now(timezone.utc).isoformat(),
            "public_gateways_last_checked_at": "2026-12-06T08:00:00+00:00",
        }

        def fake_get_json(url: str, timeout: int = 12, **kwargs):
            if "ai-gateway.vercel.sh" in url:
                return {
                    "data": [
                        {"id": "openai/gpt-4o", "name": "GPT-4o"},
                        {
                            "id": "minimax/minimax-m4",
                            "name": "MiniMax M4",
                            "context_window": 1000000,
                            "max_tokens": 65536,
                            "modalities": {"input": ["text", "image"], "output": ["text"]},
                            "pricing": {
                                "input": "0.0000008",
                                "output": "0.0000031",
                                "input_cache_read": "0.00000005",
                            },
                        },
                    ]
                }
            return {"data": []}

        # Even if minimaxm4 entered known_canon via models_dev earlier today, mdev_recent_canonical keeps it eligible
        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            cards, changed = scanner._scan_public_gateways(baselines, known_canon={"minimaxm4"})

        self.assertTrue(changed)
        vg_cards = [c for c in cards if c["id"].startswith("vercel-gateway-diff-")]
        self.assertEqual(len(vg_cards), 1)
        vc = vg_cards[0]
        self.assertEqual(vc["gateway_name"], "Vercel AI Gateway")
        self.assertEqual(vc["pricing"], "$0.80 / $3.10 per 1M ($0.05 cached)")
        self.assertEqual(vc["context_length"], 1000000)
        self.assertEqual(vc["input_modalities"], ["text", "image"])
        self.assertEqual(vc["output_modalities"], ["text"])

        leak_card = {
            "id": "leak-test-1",
            "scanner": "vertex-ai-quotas",
            "detected_at": datetime.now(timezone.utc).isoformat(),
            "pricing": "$9.99 / $19.99 per 1M",
            "models": [{"id": "gemini-4-secret", "name": "Gemini 4 Secret", "pricing": "$9.99 / $19.99 per 1M"}],
        }
        pr_mod.enrich_cards_with_pricing([vc, leak_card], pr_mod.PricingCatalog({}))
        self.assertEqual(vc["pricing"], "$0.80 / $3.10 per 1M ($0.05 cached)")
        self.assertIsNone(leak_card["pricing"])
        self.assertNotIn("pricing", leak_card["models"][0])

        stories = build_stories([vc], pricing_catalog=pr_mod.PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["first_source"], "Vercel AI Gateway")
        self.assertEqual(st["pricing"], "$0.80 / $3.10 per 1M ($0.05 cached)")
        embed = nf_mod.build_story_embed(st)
        self.assertIn("Vercel AI Gateway", embed["description"])
        self.assertIn("$0.80 / $3.10 per 1M ($0.05 cached)", embed["description"])
        self.assertIn("Context: **1,000,000**", embed["description"])

    def test_chutes_and_keyless_provider_discoveries_seed_silently_and_emit_diffs(self) -> None:
        from tracker import pricing as pr_mod, scanners as sc_mod
        from tracker.stories import build_stories

        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        state = {
            "chutes": [{"id": "Qwen/Qwen3.5-397B-A17B", "context_length": 131072}],
            "mdev": {
                "togetherai": {
                    "name": "Together AI",
                    "models": {
                        "meta-llama/Llama-3.3-70B": {"name": "Llama 3.3 70B", "release_date": "2024-12-06"},
                    },
                },
                "opencode-go": {
                    "name": "OpenCode Go",
                    "models": {
                        "gpt-5.6-luna": {"name": "GPT-5.6 Luna", "release_date": "2026-07-09"},
                    },
                },
            },
        }

        def fake_get_json(url: str, timeout: int = 12, **kwargs):
            if "llm.chutes.ai" in url:
                return {"data": state["chutes"]}
            if "models.dev/api.json" in url:
                return state["mdev"]
            return {"data": []}

        # Run 1: must seed silently with 0 cards emitted
        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            seed_cards, seed_changed = scanner._scan_public_gateways(baselines, known_canon={"qwen35397ba17b"})
        self.assertTrue(seed_changed)
        self.assertEqual(seed_cards, [])
        self.assertIn("chutes_models", baselines)
        self.assertIn("togetherai", baselines["mdev_provider_discoveries"])
        self.assertIn("opencode-go", baselines["mdev_provider_discoveries"])

        # Expire 180s provider cooldown for Run 2
        baselines["mdev_provider_discoveries_last_checked"] = "2026-12-01T00:00:00+00:00"
        state["chutes"] = [
            {"id": "Qwen/Qwen3.5-397B-A17B", "context_length": 131072},
            {"id": "Qwen/Qwen3.5-397B-A17B-TEE", "context_length": 131072},  # TEE wrapper of already-known model -> ignore
            {
                "id": "Qwen/Qwen4-35B-A3B-TEE",
                "context_length": 262144,
                "input_modalities": ["text"],
                "output_modalities": ["text"],
                "pricing": {"prompt": 0.04, "completion": 0.25},
            },
        ]
        state["mdev"]["togetherai"]["models"]["stepfun-ai/step-5"] = {
            "name": "Step-5",
            "release_date": today_str,
            "canonical_model_id": "stepfun-ai/step-5",
            "limit": {"context": 256000, "output": 32768},
            "modalities": {"input": ["text", "image"], "output": ["text"]},
            "cost": {"input": 1.0, "output": 2.7, "cache_read": 0.05},
        }
        state["mdev"]["togetherai"]["models"]["old-org/ancient-2025-model"] = {
            "name": "Ancient 2025 Model",
            "release_date": "2025-05-01",
        }
        state["mdev"]["opencode-go"]["models"]["minimax-m4"] = {
            "name": "MiniMax M4",
            "release_date": today_str,
            "canonical_model_id": "minimax/minimax-m4",
            "cost": {"input": 0.8, "output": 3.1, "cache_read": 0.05},
        }

        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json):
            diff_cards, diff_changed = scanner._scan_public_gateways(baselines, known_canon={"qwen35397ba17b"})

        self.assertTrue(diff_changed)
        by_gw = {c.get("gateway_name"): c for c in diff_cards}
        self.assertIn("Chutes", by_gw)
        self.assertIn("Together AI", by_gw)
        self.assertIn("OpenCode Go", by_gw)

        ch_card = by_gw["Chutes"]
        self.assertEqual([m["id"] for m in ch_card["models"]], ["Qwen/Qwen4-35B-A3B-TEE"])
        self.assertEqual(ch_card["pricing"], "$0.04 / $0.25 per 1M")
        self.assertEqual(ch_card["context_length"], 262144)

        tg_card = by_gw["Together AI"]
        self.assertEqual([m["id"] for m in tg_card["models"]], ["stepfun-ai/step-5"])
        self.assertEqual(tg_card["pricing"], "$1.00 / $2.70 per 1M ($0.05 cached)")

        og_card = by_gw["OpenCode Go"]
        self.assertEqual([m["id"] for m in og_card["models"]], ["minimax-m4"])
        self.assertEqual(og_card["pricing"], "$0.80 / $3.10 per 1M ($0.05 cached)")

        stories = {s["first_source"]: s for s in build_stories(diff_cards, pricing_catalog=pr_mod.PricingCatalog({}))}
        self.assertIn("Together AI", stories)
        self.assertIn("OpenCode Go", stories)
        self.assertIn("Chutes", stories)
        self.assertEqual(stories["Together AI"]["pricing"], "$1.00 / $2.70 per 1M ($0.05 cached)")

    def test_modelscope_org_scanner_seeds_silently_and_detects_new_open_weight_repo(self) -> None:
        from tracker import pricing as pr_mod, scanners as sc_mod
        from tracker.stories import build_stories

        now_ts = int(datetime.now(timezone.utc).timestamp())
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        org_payloads = {
            "Qwen": [
                {"id": "Qwen/Qwen3-32B", "name": "Qwen3-32B", "raw": {"CreatedTime": now_ts - 86400}},
            ]
        }

        def fake_fetch(org: str):
            return list(org_payloads.get(org, []))

        # Run 1: silent seed -> 0 cards
        with patch.object(scanner, "_fetch_modelscope_org_models", side_effect=fake_fetch):
            seed_cards, seed_changed = scanner._scan_modelscope_orgs(baselines, known_canon=set())
        self.assertTrue(seed_changed)
        self.assertEqual(seed_cards, [])
        self.assertIn("Qwen", baselines["modelscope_seen_repos"])
        self.assertEqual(scanner.source_health["modelscope-hub"]["status"], "ok")

        # Expire 600s cooldown and publish new repo + GGUF noise repo
        baselines["modelscope_last_checked_at"] = "2026-12-01T00:00:00+00:00"
        org_payloads["Qwen"].extend(
            [
                {
                    "id": "Qwen/Qwen4-VL-72B-Instruct",
                    "name": "Qwen4-VL-72B-Instruct",
                    "raw": {"CreatedTime": now_ts - 120, "Tasks": [{"Name": "image-text-to-text"}]},
                },
                {
                    "id": "Qwen/Qwen4-VL-72B-Instruct-GGUF",
                    "name": "Qwen4-VL-72B-Instruct-GGUF",
                    "raw": {"CreatedTime": now_ts - 60},
                },
            ]
        )

        with patch.object(scanner, "_fetch_modelscope_org_models", side_effect=fake_fetch):
            diff_cards, diff_changed = scanner._scan_modelscope_orgs(baselines, known_canon=set())
        self.assertTrue(diff_changed)
        self.assertEqual(len(diff_cards), 1)
        mc = diff_cards[0]
        self.assertEqual(mc["scanner"], "modelscope")
        self.assertEqual(mc["id"], "modelscope-Qwen_Qwen4-VL-72B-Instruct")
        self.assertEqual(mc["links"][0]["url"], "https://modelscope.cn/models/Qwen/Qwen4-VL-72B-Instruct")

        stories = build_stories([mc], pricing_catalog=pr_mod.PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["kind"], "release")
        self.assertTrue(st["open_weights"])
        self.assertEqual(st["first_source"], "ModelScope Hub")


if __name__ == "__main__":
    unittest.main()
