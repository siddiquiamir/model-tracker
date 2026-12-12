from __future__ import annotations

import json
import pathlib
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from datetime import datetime, timedelta, timezone

from tracker import novelty, scanners as scanners_module
from tracker.card_renderer import _display_model_id, render_alert_card_png, resolve_card_headline
from tracker.engine import _is_duplicate_insights_story
from tracker.extractor import docker_tag_core, extract_models_from_text
from tracker.intelligence import dedupe_intelligence_cards
import server as server_module


class _FakeCatalog:
    def released_on(self, raw):  # noqa: ANN001 - test double
        return None

    def unknown_tokens(self, raw):  # noqa: ANN001 - test double
        return []


class TestNoveltyAuditFixes(unittest.TestCase):
    def test_try_parse_dt_strict(self) -> None:
        self.assertIsNotNone(novelty._try_parse_dt("2026-12-11T03:19:47Z"))
        self.assertIsNone(novelty._try_parse_dt(""))
        self.assertIsNone(novelty._try_parse_dt("not-a-date"))
        # Legacy fallback retained for existing callers.
        self.assertIsNotNone(novelty._parse_dt("not-a-date"))

    def test_apply_flags_invalid_timestamp_and_clears_stale_hints(self) -> None:
        card = {
            "scanner": "test-scanner",
            "detected_at": "not-a-date",
            "title": "grok-4.8",
            "models": [{"id": "grok-4.8", "name": "grok-4.8"}],
            "codenames": ["stale-token"],
        }
        out = novelty.apply([card], catalog=_FakeCatalog())  # type: ignore[arg-type]
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].get("timestamp_invalid"))
        self.assertNotIn("stale-token", out[0].get("codenames") or [])

    def test_watchlist_pruned_released_family_tokens(self) -> None:
        watch = novelty.load_watchlist()
        for dead in ("astra", "sol", "terra", "luna", "neon", "argon", "carbon", "hydrogen"):
            self.assertNotIn(dead, watch)
        self.assertIn("fable", watch)
        self.assertIn("helium", watch)

    def test_hf_negative_result_not_cached(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_path = pathlib.Path(td) / "hf_created.json"

            def _raise(url, timeout=8):  # noqa: ANN001
                raise urllib.error.HTTPError(url, 404, "Not Found", hdrs=None, fp=None)

            with patch.object(novelty, "_HF_CACHE", cache_path), patch.object(
                novelty.urllib.request, "urlopen", side_effect=_raise
            ):
                self.assertEqual(novelty.hf_created_at("someorg/some-repo"), "")
            cached = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
            self.assertNotIn("someorg/some-repo", cached)


class TestIntelligenceDedupe(unittest.TestCase):
    def test_merges_cross_scanner_duplicates_into_primary(self) -> None:
        registry_api = {
            "id": "intel-aaa", "intelligence": True, "scanner": "models-dev-api",
            "family": "muse-ember-1.1", "title": "muse-ember-1.1",
            "event_label": "Registry update", "registry_update": True,
            "detected_at": "2026-12-11T18:15:30Z", "first_seen": "2026-12-11T18:15:30Z",
            "models": [{"id": "commandcode/meta/muse-ember-1.1", "name": "x", "registry_update": True}],
            "sightings": [{"source": "models-dev-git", "identifier": "vivgrid/meta/muse-ember-1.1"}],
            "registry_evidence": [{"id": "commandcode/meta/muse-ember-1.1", "build": "b1"}],
        }
        registry_git = {
            "id": "intel-bbb", "intelligence": True, "scanner": "models-dev-git",
            "family": "muse-ember-1.1", "title": "muse-ember-1.1",
            "event_label": "Registry update", "registry_update": True,
            "detected_at": "2026-12-11T13:26:39Z", "first_seen": "2026-12-11T13:26:39Z",
            "models": [{"id": "vivgrid/muse-ember-1.1", "name": "x", "registry_update": True}],
            "sightings": [], "registry_evidence": [{"id": "vivgrid/meta/muse-ember-1.1", "build": "b2"}],
        }
        primary = {
            "id": "intel-ccc", "intelligence": True, "scanner": "litellm-intelligence",
            "family": "muse-ember-1.1", "title": "muse-ember-1.1",
            "event_label": "New identifier", "registry_update": False,
            "detected_at": "2026-12-08T18:47:05Z", "first_seen": "2026-12-08T18:47:05Z",
            "models": [{"id": "meta/muse-ember-1.1", "name": "x"}],
            "sightings": [], "registry_evidence": [],
            "confidence": {"novelty": {"level": "new identifier"}},
        }
        plain = {"id": "plain-1", "scanner": "npm", "title": "Unrelated", "models": []}
        out = dedupe_intelligence_cards([registry_api, plain, registry_git, primary])
        muses = [c for c in out if c.get("family") == "muse-ember-1.1"]
        self.assertEqual(len(muses), 1)
        merged = muses[0]
        self.assertEqual(merged["id"], "intel-ccc")
        self.assertEqual(
            {m["id"] for m in merged["models"]},
            {"commandcode/meta/muse-ember-1.1", "vivgrid/muse-ember-1.1", "meta/muse-ember-1.1"},
        )
        self.assertEqual(merged["source_scanners"], ["litellm-intelligence", "models-dev-api", "models-dev-git"])
        self.assertEqual(set(merged["merged_card_ids"]), {"intel-aaa", "intel-bbb"})
        self.assertEqual(merged["detected_at"], "2026-12-08T18:47:05Z")
        self.assertIn(plain, out)

    def test_merges_gemini_prefix_spelling_variants(self) -> None:
        a = {
            "id": "intel-n1", "intelligence": True, "scanner": "models-dev-git",
            "family": "gemini-nano-banana-3", "title": "gemini-nano-banana-3",
            "event_label": "Registry update", "registry_update": True,
            "detected_at": "2026-12-11T15:51:24Z", "first_seen": "2026-12-11T15:51:24Z",
            "models": [{"id": "google/gemini-nano-banana-3", "name": "x", "registry_update": True}],
            "sightings": [], "registry_evidence": [],
        }
        b = {
            "id": "intel-n2", "intelligence": True, "scanner": "litellm-intelligence",
            "family": "nano-banana-3", "title": "nano-banana-3",
            "event_label": "Registry update", "registry_update": True,
            "detected_at": "2026-12-10T00:09:53Z", "first_seen": "2026-12-10T00:09:53Z",
            "models": [{"id": "fal_ai/google/nano-banana-3", "name": "x", "registry_update": True}],
            "sightings": [], "registry_evidence": [],
        }
        out = dedupe_intelligence_cards([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(
            {m["id"] for m in out[0]["models"]},
            {"google/gemini-nano-banana-3", "fal_ai/google/nano-banana-3"},
        )


class TestExtractorTestContextMasking(unittest.TestCase):
    def test_test_only_ids_excluded_but_production_kept(self) -> None:
        text = (
            'pub const DEFAULT_MODEL: &str = "grok-4.7";\n'
            '#[test]\nfn picker() { let m = "grok-4.8"; assert!(m.contains("grok-4.8")); }\n'
            '#[test_case("gpt-6.3-astra", true)]\nfn future() {}\n'
            'pub fn prod() -> &\'static str { "grok-4.8" }\n'
        )
        found = extract_models_from_text(text)
        self.assertIn("grok-4.7", found)
        self.assertIn("grok-4.8", found)  # production occurrence preserved
        self.assertNotIn("gpt-6.3-astra", found)  # test_case-only occurrence masked

    def test_cfg_test_module_masked(self) -> None:
        text = (
            'pub const M: &str = "gpt-6.2-astra";\n'
            '#[cfg(test)]\nmod tests { fn t() { let x = "gpt-6.3-astra"; } }\n'
        )
        found = extract_models_from_text(text)
        self.assertIn("gpt-6.2-astra", found)
        self.assertNotIn("gpt-6.3-astra", found)


class TestServerHelpers(unittest.TestCase):
    def test_digest_ignores_volatile_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "data").mkdir(parents=True)
            base = {"generated_at": "2026-12-11T00:00:00Z", "scan_completed_at": "2026-12-11T00:00:01Z",
                    "stats": {"new_in_this_scan": 0}, "cards": [{"id": "a", "detected_at": "2026-12-11T00:00:00Z"}]}
            p = root / "data" / "feed.json"
            p.write_text(json.dumps(base), encoding="utf-8")
            d1 = server_module._feed_content_digest(root, ["data/feed.json"])
            base2 = {**base, "generated_at": "2026-12-11T01:00:00Z", "scan_completed_at": "2026-12-11T01:00:01Z",
                     "stats": {"new_in_this_scan": 5}}
            p.write_text(json.dumps(base2), encoding="utf-8")
            d2 = server_module._feed_content_digest(root, ["data/feed.json"])
            self.assertEqual(d1, d2)
            base3 = json.loads(json.dumps(base2))
            base3["cards"] = [{"id": "b", "detected_at": "2026-12-11T01:00:00Z"}]
            p.write_text(json.dumps(base3), encoding="utf-8")
            self.assertNotEqual(d1, server_module._feed_content_digest(root, ["data/feed.json"]))

    def test_authorized_scan_token_logic(self) -> None:
        self.assertTrue(server_module._authorized_scan({}, ""))
        self.assertFalse(server_module._authorized_scan({}, "secret"))
        self.assertTrue(server_module._authorized_scan({"X-ModelPulse-Token": "secret"}, "secret"))
        self.assertTrue(server_module._authorized_scan({"Authorization": "Bearer secret"}, "secret"))
        self.assertFalse(server_module._authorized_scan({"Authorization": "Bearer wrong"}, "secret"))

    def test_data_only_conflict_classifier(self) -> None:
        self.assertTrue(server_module._data_only_conflict(["data/feed.json", "docs/data/feed.json"]))
        self.assertFalse(server_module._data_only_conflict(["tracker/engine.py"]))
        self.assertFalse(server_module._data_only_conflict([]))


class TestDuplicateInsightsSuppression(unittest.TestCase):
    def test_same_models_same_tool_suppressed_new_model_alerts(self) -> None:
        prev = [{
            "id": "story-old", "cli_insights": True, "insights_tool_slug": "codex",
            "discord_alerted_at": "2026-12-11T03:00:00Z",
            "models": [{"id": "gpt-9-test"}],
        }]
        dup = {"id": "story-new", "cli_insights": True, "insights_tool_slug": "codex", "models": [{"id": "gpt-9-test"}]}
        fresh = {"id": "story-new2", "cli_insights": True, "insights_tool_slug": "codex", "models": [{"id": "gpt-9-other"}]}
        plain = {"id": "story-x", "models": [{"id": "gpt-9-test"}]}
        self.assertTrue(_is_duplicate_insights_story(dup, prev))
        self.assertFalse(_is_duplicate_insights_story(fresh, prev))
        self.assertFalse(_is_duplicate_insights_story(plain, prev))
        self.assertFalse(_is_duplicate_insights_story(dup, []))


class TestDockerTagCore(unittest.TestCase):
    def test_kimi_build_variants_converge(self) -> None:
        cores = {
            docker_tag_core(t)
            for t in (
                "kimi-k31-mc-cu132-d72a8848",
                "kimi-k31-mc-arm64-cu132-d72a8848",
                "kimi-k31-mc-x86_64-cu132-d72a8848",
                "kimi-k31-cbadf19",
            )
        }
        self.assertEqual(cores, {"kimi-k31"})

    def test_sglang_hash_variants_converge(self) -> None:
        cores = {
            docker_tag_core(t)
            for t in (
                "qwen38-fn-gb300-c8fee7c",
                "qwen38-fn-gb300-1cb9601",
                "qwen38-fn-gb300-70d8dfe",
            )
        }
        self.assertEqual(cores, {"qwen38-fn"})

    def test_infra_only_tags_collapse_to_model(self) -> None:
        self.assertEqual(docker_tag_core("glm53-fp8kv-rubin-c569263"), "glm53")
        self.assertEqual(docker_tag_core("nightly-dsv41-flash-mi355x-fp4"), "deepseek-v41-flash")


class TestDockerScannerCoreSuppression(unittest.TestCase):
    def _baselines(self, seen_tags, seen_cores=None):
        b = {
            "docker_hub_seen_tags": seen_tags,
            "docker_hub_last_checked": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
        }
        if seen_cores is not None:
            b["docker_hub_seen_cores"] = seen_cores
        return b

    def _scan(self, baselines, tag_names):
        scanner = scanners_module.HighAlphaLeakChannelsScanner()
        doc = {"results": [{"name": t} for t in tag_names]}
        with patch.object(scanners_module, "_http_get_json", return_value=doc):
            return scanner._scan_docker_hub_tags(baselines, set())

    def test_seen_core_suppresses_new_build_hash(self) -> None:
        baselines = self._baselines(
            {"vllm/vllm-openai": ["kimi-k31-cbadf19"]},
            {"vllm/vllm-openai": ["kimi-k31"]},
        )
        cards, _changed = self._scan(
            baselines,
            ["kimi-k31-mc-cu132-d72a8848", "kimi-k31-mc-arm64-cu132-d72a8848"],
        )
        self.assertEqual(cards, [])
        self.assertIn("kimi-k31", baselines["docker_hub_seen_cores"]["vllm/vllm-openai"])

    def test_cores_migrated_from_seen_tags_suppress_rebuilds(self) -> None:
        # Pre-fix baselines have exact tags but no cores key: migration must
        # derive cores so the next build of the same model does not re-alert.
        baselines = self._baselines({"vllm/vllm-openai": ["kimi-k31-cbadf19"]})
        cards, _changed = self._scan(baselines, ["kimi-k31-mc-cu132-d72a8848"])
        self.assertEqual(cards, [])
        self.assertIn("kimi-k31", baselines["docker_hub_seen_cores"]["vllm/vllm-openai"])

    def test_fresh_core_alerts_once_grouped(self) -> None:
        baselines = self._baselines(
            {"vllm/vllm-openai": ["unrelated-tag"]},
            {"vllm/vllm-openai": ["unrelated-tag"]},
        )
        cards, _changed = self._scan(
            baselines,
            [
                "kimi-k31-mc-cu132-d72a8848",
                "kimi-k31-mc-arm64-cu132-d72a8848",
                "kimi-k31-mc-x86_64-cu132-d72a8848",
            ],
        )
        vllm_cards = [c for c in cards if "vllm" in c["id"]]
        self.assertEqual(len(vllm_cards), 1)
        self.assertEqual(
            {m["id"] for m in vllm_cards[0]["models"]},
            {
                "kimi-k31-mc-cu132-d72a8848",
                "kimi-k31-mc-arm64-cu132-d72a8848",
                "kimi-k31-mc-x86_64-cu132-d72a8848",
            },
        )


class TestDedupeDockerCards(unittest.TestCase):
    def test_historical_docker_rebuilds_merge_into_one_card(self) -> None:
        dec8 = {
            "id": "docker-hub-vllm_vllm-openai-8d19a8cb", "scanner": "docker-hub",
            "title": "vLLM Docker: kimi-k31-cbadf19",
            "detected_at": "2026-12-08T23:18:26Z", "first_seen": "2026-12-08T23:18:26Z",
            "models": [
                {"id": "kimi-k31-cbadf19", "name": "kimi-k31-cbadf19"},
                {"id": "kimi-k31-mc-arm64-cu132", "name": "kimi-k31-mc-arm64-cu132"},
                {"id": "kimi-k31-mc-x86_64-cu132", "name": "kimi-k31-mc-x86_64-cu132"},
            ],
            "sightings": [], "registry_evidence": [],
        }
        dec12 = {
            "id": "docker-hub-vllm_vllm-openai-e07cc064", "scanner": "docker-hub",
            "title": "vLLM Docker: kimi-k31-mc-cu132-d72a8848",
            "detected_at": "2026-12-12T07:55:03Z", "first_seen": "2026-12-12T07:55:03Z",
            "models": [
                {"id": "kimi-k31-mc-cu132-d72a8848", "name": "kimi-k31-mc-cu132-d72a8848"},
                {"id": "kimi-k31-mc-arm64-cu132-d72a8848", "name": "kimi-k31-mc-arm64-cu132-d72a8848"},
            ],
            "sightings": [], "registry_evidence": [],
        }
        out = dedupe_intelligence_cards([dec12, dec8])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["id"], dec8["id"])
        self.assertEqual(len(out[0]["models"]), 5)
        self.assertEqual(out[0]["merged_card_ids"], [dec12["id"]])


class TestCliFeatureRpcGlueAndRegistry(unittest.TestCase):
    def _snap(self, rpcs):
        routes = {k: [f"/google.gca.aicode.v1main.PredictionService/{k}"] for k in rpcs}
        return {
            "models": [],
            "feature_rpcs": routes,
            "detected_at": "2026-12-12T00:00:00Z",
            "changelog_sections": {},
            "cli_features": {"subcommands": [], "slash_commands": [], "flags": []},
        }

    def _diff(self, scanner, old_snap, new_snap):
        old_b = {"version": "1.0", "execution_id": "1", "archive_url": "https://x/old.tgz", "feed_url": "https://x/releases"}
        new_b = {"version": "1.1", "execution_id": "2", "archive_url": "https://x/new.tgz", "feed_url": "https://x/releases"}
        snaps = {"1.0": old_snap, "1.1": new_snap}
        with patch.object(scanner, "get_snapshot_for_build", side_effect=lambda b: snaps[b["version"]]):
            return scanner.diff_two_builds(old_b, new_b, include_feature_rpcs=True)

    def test_glued_variant_suppressed_genuine_extension_kept(self) -> None:
        scanner = scanners_module.AntigravityCliScanner()
        old_snap = self._snap(["ClaimBankedQuotaReset"])
        new_snap = self._snap(["ClaimBankedQuotaReset", "ClaimBankedQuotaResettls", "ClaimBankedQuotaResetV2"])
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(scanners_module, "CACHE_DIR", pathlib.Path(tmp)):
                cards = self._diff(scanner, old_snap, new_snap)
        mids = {m["id"] for c in cards for m in c.get("models", [])}
        self.assertNotIn("ClaimBankedQuotaResettls", mids)
        self.assertIn("ClaimBankedQuotaResetV2", mids)

    def test_seen_registry_suppresses_second_diff(self) -> None:
        scanner = scanners_module.AntigravityCliScanner()
        old_snap = self._snap([])
        new_snap = self._snap(["ClaimBankedQuotaReset"])
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(scanners_module, "CACHE_DIR", pathlib.Path(tmp)):
                cards1 = self._diff(scanner, old_snap, new_snap)
                rpc_ids1 = {m["id"] for c in cards1 if c.get("is_feature_rpc") for m in c.get("models", [])}
                self.assertIn("ClaimBankedQuotaReset", rpc_ids1)
                cards2 = self._diff(scanner, old_snap, new_snap)
        self.assertEqual([c for c in cards2 if c.get("is_feature_rpc")], [])

    def test_cross_window_anchor_trims_glued_method(self) -> None:
        import gzip
        import hashlib
        import io

        filler = b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(12000))
        payload = (
            b"/google.gca.aicode.v1main.PredictionService/ClaimBankedQuotaResettls"
            + filler
            + b"ClaimBankedQuotaResetRequestClaimBankedQuotaResetResponse"
        )
        gz = gzip.compress(payload)

        class _FakeResp(io.BytesIO):
            headers = {"Last-Modified": "Fri, 12 Dec 2026 00:00:00 GMT"}
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_urlopen(req, timeout=90):
            return _FakeResp(gz)

        build = {"version": "9.9", "execution_id": "42", "archive_url": "https://x/new.tgz", "feed_url": "https://x/releases"}
        scanner = scanners_module.AntigravityCliScanner()
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(scanners_module, "CACHE_DIR", pathlib.Path(tmp)), \
                 patch("urllib.request.urlopen", side_effect=fake_urlopen):
                snap = scanner.get_snapshot_for_build(build)
        self.assertIn("ClaimBankedQuotaReset", snap["feature_rpcs"])
        self.assertNotIn("ClaimBankedQuotaResettls", snap["feature_rpcs"])


class TestCardHeadlineRenames(unittest.TestCase):
    """Plain-English headlines: verb-first, no bare 'ID in …' surfaces."""

    def test_docker_hub_headline(self) -> None:
        story = {
            "kind": "leak", "provider_slug": "qwen", "provider_name": "Qwen",
            "sources": [{"scanner": "docker-hub", "label": "Docker Hub"}],
            "models": [{"id": "qwen38-fn-gb300-7b6b75e"}],
        }
        self.assertEqual(resolve_card_headline(story), "New model image tag on Docker Hub")

    def test_npm_headline(self) -> None:
        story = {
            "kind": "leak", "provider_slug": "openai", "provider_name": "OpenAI",
            "sources": [{"scanner": "npm", "label": "npm SDK release"}],
            "models": [{"id": "gpt-6.3"}],
        }
        self.assertEqual(resolve_card_headline(story), "New model ID in npm SDK release")

    def test_registry_update_vs_new_listing(self) -> None:
        base = {
            "provider_slug": "openai", "provider_name": "OpenAI",
            "sources": [{"scanner": "litellm-intelligence", "label": "LiteLLM commit-pinned registry"}],
            "models": [{"id": "gpt-9-test"}],
        }
        self.assertEqual(
            resolve_card_headline({**base, "kind": "registry", "event_label": "Registry update"}),
            "Registry update in LiteLLM registry",
        )
        self.assertEqual(
            resolve_card_headline({**base, "kind": "leak", "event_label": "New identifier"}),
            "New model listed in LiteLLM registry",
        )

    def test_fallback_headlines(self) -> None:
        reg = {
            "kind": "registry", "provider_slug": "openai", "provider_name": "OpenAI",
            "scanner": "devin-cli", "models": [{"id": "gpt-9-test"}],
        }
        self.assertEqual(resolve_card_headline(reg), "OpenAI registry update")
        unver = {
            "kind": "unverified", "provider_slug": "google", "provider_name": "Google",
            "scanner": "some-new-scanner", "models": [{"id": "gemini-9-test"}],
        }
        self.assertEqual(resolve_card_headline(unver), "Unverified Google model signal")
        rel = {
            "kind": "release", "provider_slug": "openai", "provider_name": "OpenAI",
            "scanner": "some-new-scanner", "models": [{"id": "gpt-9-test"}],
        }
        self.assertEqual(resolve_card_headline(rel), "New OpenAI Model")
        self.assertEqual(
            resolve_card_headline({"card_headline": "New AGY CLI RPC"}),
            "New Antigravity CLI RPC",
        )

    def test_legacy_stored_generic_headlines_recompute(self) -> None:
        docker_story = {
            "card_headline": "ID in Docker Hub",
            "kind": "leak", "provider_slug": "qwen", "provider_name": "Qwen",
            "sources": [{"scanner": "docker-hub", "label": "Docker Hub"}],
            "models": [{"id": "qwen38-fn-gb300-7b6b75e"}],
        }
        self.assertEqual(resolve_card_headline(docker_story), "New model image tag on Docker Hub")
        npm_story = {
            "card_headline": "ID in npm SDK release",
            "kind": "leak", "provider_slug": "openai", "provider_name": "OpenAI",
            "sources": [{"scanner": "npm", "label": "npm SDK release"}],
            "models": [{"id": "gpt-6.3"}],
        }
        self.assertEqual(resolve_card_headline(npm_story), "New model ID in npm SDK release")

    def test_live_api_headline_is_short_provider_model(self) -> None:
        story = {
            "kind": "release", "provider_slug": "openai", "provider_name": "OpenAI",
            "sources": [{"scanner": "live-api-diff", "label": "Live Provider API", "detected_at": "2026-12-11T18:54:15Z"}],
            "models": [{"id": "gpt-6.3-astra", "name": "GPT 6.3 Astra"}],
        }
        self.assertEqual(resolve_card_headline(story), "New OpenAI Model")
        legacy = {**story, "card_headline": "Listed on Live Provider API"}
        self.assertEqual(resolve_card_headline(legacy), "New OpenAI Model")
        # Single-source live-API alerts are taxonomy "leak" until a release
        # source merges — headline still uses the short form, not "Model ID".
        self.assertEqual(resolve_card_headline({**story, "kind": "leak"}), "New OpenAI Model")
        raw_card = {
            "scanner": "live-api-diff", "provider_slug": "openai", "provider_name": "OPENAI",
            "models": [{"id": "gpt-6.3-astra", "name": "GPT 6.3 Astra"}],
        }
        self.assertEqual(resolve_card_headline(raw_card), "New OpenAI Model")
        pulled = {**raw_card, "pulled_from_api": True, "is_removal": True}
        self.assertEqual(resolve_card_headline(pulled), "Pulled OpenAI Model")

    def test_png_bullet_display_labels(self) -> None:
        # Clean IDs humanize (Lumina-style); evidence IDs stay verbatim.
        self.assertEqual(_display_model_id("gpt-6.3-astra", "GPT 6.3 Astra"), "GPT 6.3 Astra")
        self.assertEqual(_display_model_id("gpt-6.3-astra"), "GPT 6.3 Astra")
        self.assertEqual(_display_model_id("gemini-4-neon"), "Gemini 4 Neon")
        self.assertEqual(_display_model_id("openai/gpt-6.3-astra"), "openai/gpt-6.3-astra")
        self.assertEqual(_display_model_id("global.openai.gpt-6.3-astra"), "global.openai.gpt-6.3-astra")
        self.assertEqual(_display_model_id("kimi-k31-mc-cu132-d72a8848"), "kimi-k31-mc-cu132-d72a8848")
        self.assertEqual(_display_model_id("ClaimBankedQuotaReset", "Claim Banked Quota Reset"), "ClaimBankedQuotaReset")
        docker_item = {"scanner": "docker-hub"}
        self.assertEqual(
            _display_model_id("qwen38-fn-gb300", "qwen38-fn-gb300", item=docker_item),
            "qwen38-fn-gb300",
        )
        self.assertEqual(
            _display_model_id("gemini-4-neon", "Gemini 4 Neon", is_checkpoint=True),
            "gemini-4-neon",
        )

    def test_live_api_png_renders_with_short_headline(self) -> None:
        story = {
            "kind": "release", "provider_slug": "openai", "provider_name": "OpenAI",
            "sources": [{"scanner": "live-api-diff", "label": "Live Provider API", "detected_at": "2026-12-11T18:54:15Z"}],
            "models": [{"id": "gpt-6.3-astra", "name": "GPT 6.3 Astra"}],
            "detected_at": "2026-12-11T18:54:15Z",
        }
        png = render_alert_card_png(story)
        self.assertTrue(png and png.startswith(b"\x89PNG"))


if __name__ == "__main__":
    unittest.main()
