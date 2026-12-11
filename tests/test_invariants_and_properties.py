"""Generative property and system-invariant tests for ModelPulse.

Turns historical bug classes and implicit tracker invariants into randomized,
deterministic property checks across >1,000 generated cases:
  1. Source-file path & extension immunity in engine PR leak extraction
  2. Silent first-run bootstrap invariant (0 rollout spam on empty baselines)
  3. Idempotency invariant (back-to-back identical upstream state -> 0 new cards)
  4. Router/reseller prefix lab-attribution preservation across all _ROUTER_PREFIXES
  5. Bare-family anti-collapse invariant in story_key()
  6. Explicit-only endpoint pricing preservation & leak-card pricing stripping
  7. Thread-safe concurrent _load_baselines / _save_baselines delta merging
  8. HTTP ETag -> If-None-Match -> 304 Not Modified conditional cache roundtrip
  9. Parallel scanner speedup invariant (parallel wall time << sum of task sleeps)
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import io
import itertools
import json
import pathlib
import random
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error

from tracker import pricing as pr_mod, scanners as sc_mod
from tracker.stories import _BARE_FAMILY_KEYS, _ROUTER_PREFIXES, build_stories, story_key


class TrackerPropertyAndInvariantTests(unittest.TestCase):
    def test_property_pr_scanner_never_emits_source_code_paths_or_extensions(self) -> None:
        rng = random.Random(20261206)
        orgs = [
            "openai", "google", "Qwen", "deepseek-ai", "nvidia", "xai-org",
            "MiniMaxAI", "moonshotai", "zai-org", "mistralai", "meta-llama",
        ]
        dirs = ["", "src/protocols/", "pkg/router/", "vllm/models/", "sgl-gateway/src/"]
        stems = ["chat", "router", "mod", "attention", "kernel", "config", "server", "client", "gpt6-helper"]
        exts = [
            ".rs", ".py", ".go", ".ts", ".tsx", ".js", ".cpp", ".cc", ".cu", ".cuh",
            ".h", ".hpp", ".toml", ".yaml", ".yml", ".json", ".proto", ".md", ".txt",
            ".sh", ".lock", ".safetensors", ".onnx", ".pt", ".p",
        ]

        pr_items = []
        for idx in range(1, 260):
            org = rng.choice(orgs)
            d_prefix = rng.choice(dirs)
            stem = rng.choice(stems)
            ext = rng.choice(exts)
            fake_path = f"{d_prefix}{org}/{stem}{ext}"
            pr_items.append(
                {
                    "number": 1000 + idx,
                    "state": "open",
                    "created_at": "2026-12-06T12:00:00Z",
                    "title": f"[Models] Add support for {fake_path}",
                    "body": f"Touches `{fake_path}` and `{org}/{stem}/subfile.rs`.",
                }
            )
        # Add one genuine Hugging Face URL to prove true positives still fire
        pr_items.append(
            {
                "number": 9999,
                "state": "open",
                "created_at": "2026-12-06T12:05:00Z",
                "title": "[New Model] Add day-0 support for Qwen/Qwen4-Next-80B",
                "body": "Weights: https://huggingface.co/Qwen/Qwen4-Next-80B",
            }
        )

        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines = {"engine_seen_prs": {"sgl-project/sglang": [1]}}

        def fake_get_json(url: str, timeout: int = 12, **kwargs):
            if "sgl-project/sglang/pulls" in url:
                return pr_items
            return []

        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json), patch.object(
            scanner, "_hf_repo_public_since", return_value=False
        ):
            cards, changed = scanner._scan_inference_engine_prs(baselines, known_canon=set())

        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        self.assertEqual([m["id"] for m in cards[0]["models"]], ["Qwen/Qwen4-Next-80B"])

    def test_property_silent_first_run_seed_and_second_run_idempotency(self) -> None:
        today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        now_ts = int(datetime.now(timezone.utc).timestamp())
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        def fake_get_json(url: str, timeout: int = 12, **kwargs):
            if "opencode.ai/zen" in url:
                return {"data": [{"id": "stealth-nebula-v1"}]}
            if "ai-gateway.vercel.sh" in url:
                return {"data": [{"id": "minimax/minimax-m4", "name": "MiniMax M4", "pricing": {"input": "0.0000008", "output": "0.0000031"}}]}
            if "api.deepinfra.com" in url:
                return {"data": [{"id": f"Qwen/Model-{i}"} for i in range(25)]}
            if "llm.chutes.ai" in url:
                return {"data": [{"id": "Qwen/Qwen4-35B-A3B-TEE", "pricing": {"prompt": 0.04, "completion": 0.25}}]}
            if "models.dev/api.json" in url:
                return {
                    "togetherai": {"name": "Together AI", "models": {"stepfun-ai/step-5": {"name": "Step-5", "release_date": today_str}}},
                    "opencode-go": {"name": "OpenCode Go", "models": {"minimax-m4": {"name": "MiniMax M4", "release_date": today_str}}},
                }
            if "hub.docker.com" in url:
                return {"results": [{"name": "v0.9.0-qwen4", "last_updated": "2026-12-06T10:00:00Z"}]}
            if "prices.azure.com" in url:
                return {"Items": [{"productName": "Azure OpenAI Reasoning", "skuName": "gpt-6.2-global-inp", "meterName": "gpt-6.2 inp"}], "NextPageLink": None}
            if "pricing.us-east-1.amazonaws.com" in url:
                return {"products": {"P1": {"attributes": {"model": "Claude Fable 5.5"}}}}
            return {}

        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json), patch.object(
            sc_mod,
            "_http_get_bytes",
            return_value=b'{"products": {"P1": {"attributes": {"model": "Claude Fable 5.5"}}}}',
        ), patch.object(
            scanner,
            "_fetch_modelscope_org_models",
            return_value=[{"id": "Qwen/Qwen4-72B", "name": "Qwen4-72B", "raw": {"CreatedTime": now_ts - 60}}],
        ):
            # Invariant A: Cold start with empty baseline emits 0 cards across every scanner
            c_gw, _ = scanner._scan_public_gateways(baselines, known_canon=set())
            c_ms, _ = scanner._scan_modelscope_orgs(baselines, known_canon=set())
            c_dh, _ = scanner._scan_docker_hub_tags(baselines, known_canon=set())
            c_cc, _ = scanner._scan_cloud_model_catalogs(baselines, known_canon=set())
            self.assertEqual(c_gw, [])
            self.assertEqual(c_ms, [])
            self.assertEqual(c_dh, [])
            self.assertEqual(c_cc, [])

            # Expire cooldowns and re-run with identical upstream state -> Invariant B: Idempotency (0 cards)
            for k in (
                "mdev_provider_discoveries_last_checked",
                "modelscope_last_checked_at",
                "docker_hub_last_checked",
                "cloud_catalog_azure_last_checked",
                "cloud_catalog_bedrock_last_checked",
            ):
                baselines[k] = "2026-12-01T00:00:00+00:00"
            c_gw2, _ = scanner._scan_public_gateways(baselines, known_canon=set())
            c_ms2, _ = scanner._scan_modelscope_orgs(baselines, known_canon=set())
            c_dh2, _ = scanner._scan_docker_hub_tags(baselines, known_canon=set())
            c_cc2, _ = scanner._scan_cloud_model_catalogs(baselines, known_canon=set())
            self.assertEqual(c_gw2, [])
            self.assertEqual(c_ms2, [])
            self.assertEqual(c_dh2, [])
            self.assertEqual(c_cc2, [])

    def test_property_router_prefixes_never_clobber_creator_lab(self) -> None:
        lab_cases = [
            ("minimax/minimax-m4", "minimax"),
            ("Qwen/Qwen4-35B-A3B", "qwen"),
            ("deepseek-ai/DeepSeek-V4", "deepseek"),
            ("openai/gpt-6.2-astra", "openai"),
            ("anthropic/claude-opus-5.5", "anthropic"),
            ("google/gemini-4-neon", "google"),
            ("zai-org/GLM-5.4", "zai"),
            ("moonshotai/Kimi-K4", "kimi"),
            ("xai-org/grok-4.3", "xai"),
            ("mistralai/mistral-large-3", "mistral"),
        ]
        now_iso = datetime.now(timezone.utc).isoformat()
        empty_pricing = pr_mod.PricingCatalog({})

        for router in sorted(_ROUTER_PREFIXES):
            for model_tail, expected_slug in lab_cases:
                prefixed_id = f"{router}/{model_tail}"
                card = {
                    "id": f"gw-{router}-{expected_slug}",
                    "scanner": "gateway-radar",
                    "header": "LIVE GATEWAY DIFF",
                    "title": f"New Model: {prefixed_id}",
                    "provider_slug": "openrouter",
                    "provider_name": "",
                    "detected_at": now_iso,
                    "models": [{"id": prefixed_id, "name": model_tail.split("/")[-1]}],
                }
                stories = build_stories([card], pricing_catalog=empty_pricing)
                self.assertEqual(len(stories), 1)
                self.assertEqual(
                    stories[0]["provider_slug"],
                    expected_slug,
                    f"Router prefix '{router}/' clobbered '{model_tail}' -> {stories[0]['provider_slug']}",
                )

    def test_property_story_key_never_collapses_distinct_aliases_into_bare_family(self) -> None:
        suffixes = [
            "chat-latest", "preview", "online", "router", "default",
            "thinking-preview", "fast-latest", "pro-preview", "batch",
        ]
        for fam in sorted(_BARE_FAMILY_KEYS):
            for sfx in suffixes:
                raw = f"{fam}-{sfx}"
                sk = story_key(raw)
                self.assertTrue(sk, f"Empty story_key for {raw}")
                self.assertNotEqual(
                    sk,
                    fam,
                    f"Distinct alias '{raw}' collapsed into bare family key '{fam}'",
                )

    def test_property_explicit_pricing_preserved_and_non_gateway_pricing_stripped(self) -> None:
        rng = random.Random(42)
        non_gateway_scanners = [
            "vertex-ai-quotas", "cloud-billing", "ide-build-diff", "engine-pr-leak",
            "huggingface", "modelscope", "lmarena", "design-arena", "docs-radar",
        ]
        for i in range(80):
            inp_per_m = round(rng.uniform(0.02, 30.0), 2)
            out_per_m = round(inp_per_m * rng.uniform(2.0, 6.0), 2)
            cache_per_m = round(inp_per_m * 0.1, 3) if (i % 2 == 0) else 0.0

            # Test both per-token (Vercel/OpenRouter) and per-1M (Chutes/models.dev) representations
            per_tok = {
                "input": f"{inp_per_m / 1_000_000:.10f}",
                "output": f"{out_per_m / 1_000_000:.10f}",
                **({"input_cache_read": f"{cache_per_m / 1_000_000:.10f}"} if cache_per_m > 0 else {}),
            }
            per_m = {
                "prompt": inp_per_m,
                "completion": out_per_m,
                **({"cache_read": cache_per_m} if cache_per_m > 0 else {}),
            }
            fmt_tok = sc_mod._format_gateway_pricing(per_tok, per_million=None)
            fmt_m = sc_mod._format_gateway_pricing(per_m, per_million=None)
            self.assertEqual(fmt_tok, fmt_m)
            self.assertIn("per 1M", fmt_tok)
            if cache_per_m > 0:
                self.assertIn("cached)", fmt_tok)

            gw_card = {
                "id": f"gw-{i}",
                "scanner": "gateway-radar" if (i % 2 == 0) else "openrouter",
                "detected_at": datetime.now(timezone.utc).isoformat(),
                "models": [{"id": f"openai/gpt-6.{i}", "name": f"GPT 6.{i}", "pricing": fmt_tok}],
            }
            leak_sc = rng.choice(non_gateway_scanners)
            leak_card = {
                "id": f"lk-{i}",
                "scanner": leak_sc,
                "detected_at": datetime.now(timezone.utc).isoformat(),
                "pricing": "$99.00 / $199.00 per 1M",
                "models": [{"id": f"secret-{i}", "name": f"Secret {i}", "pricing": "$99.00 / $199.00 per 1M"}],
            }
            pr_mod.enrich_cards_with_pricing([gw_card, leak_card], pr_mod.PricingCatalog({}))
            self.assertEqual(gw_card["pricing"], fmt_tok)
            self.assertIsNone(leak_card["pricing"])
            self.assertNotIn("pricing", leak_card["models"][0])

    def test_invariant_concurrent_save_baselines_preserves_all_disjoint_thread_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_bl = pathlib.Path(tmp) / "source_baselines.json"
            temp_bl.write_text(
                json.dumps({"shared_seed": ["init"], "obsolete_0": True, "obsolete_1": True}),
                encoding="utf-8",
            )
            with patch.object(sc_mod, "BASELINES_FILE", temp_bl):
                barrier = threading.Barrier(10)
                errors: list[Exception] = []

                def _worker(tid: int) -> None:
                    try:
                        b = sc_mod._load_baselines()
                        barrier.wait(timeout=5.0)
                        b[f"scanner_key_{tid}"] = [f"model-{tid}-{j}" for j in range(5)]
                        if tid in (0, 1):
                            b.pop(f"obsolete_{tid}", None)
                        sc_mod._save_baselines(b)
                    except Exception as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10.0)

                self.assertEqual(errors, [])
                final_disk = json.loads(temp_bl.read_text(encoding="utf-8"))
                self.assertEqual(final_disk["shared_seed"], ["init"])
                self.assertNotIn("obsolete_0", final_disk)
                self.assertNotIn("obsolete_1", final_disk)
                for i in range(10):
                    self.assertEqual(
                        final_disk.get(f"scanner_key_{i}"),
                        [f"model-{i}-{j}" for j in range(5)],
                    )

    def test_disjoint_snapshot_writes_survive_arbitrary_intervening_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "baseline.json"
            with patch.object(sc_mod, "BASELINES_FILE", path):
                for n in (1, 128, 130, 257):
                    with self.subTest(n=n):
                        path.write_text('{"obsolete": true}', encoding="utf-8")
                        first = sc_mod._load_baselines()
                        others = [sc_mod._load_baselines() for _ in range(n)]
                        others[-1]["sibling"] = [n]
                        sc_mod._save_baselines(others[-1])
                        del first["obsolete"]
                        sc_mod._save_baselines(first)
                        self.assertEqual(json.loads(path.read_bytes()), {"sibling": [n]})

    def test_invariant_http_etag_cache_sends_if_none_match_and_serves_304(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            etag_dir = pathlib.Path(tmp) / "http_etag"
            seen_if_none_match: list[str] = []
            calls = {"n": 0}

            class _FakeResp:
                def __init__(self, payload: bytes, headers: dict):
                    self._buf = io.BytesIO(payload)
                    self.headers = headers

                def read(self) -> bytes:
                    return self._buf.read()

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

            def fake_urlopen(req, timeout=12):
                calls["n"] += 1
                inm = req.get_header("If-none-match") or req.headers.get("If-none-match") or ""
                seen_if_none_match.append(inm)
                if calls["n"] == 1:
                    return _FakeResp(b'{"data": [{"id": "qwen/qwen4-max"}]}', {"ETag": '"etag-v1"'})
                err_fp = io.BytesIO(b"")
                err = urllib.error.HTTPError(req.full_url, 304, "Not Modified", {"ETag": '"etag-v1"'}, err_fp)
                err_fp.close()
                raise err

            with patch.object(sc_mod, "_HTTP_CACHE_DIR", etag_dir), patch.dict(
                sc_mod._HTTP_MEM_CACHE, {}, clear=True
            ), patch.object(sc_mod, "_HTTP_MEM_TTL_SECONDS", 0.0), patch("urllib.request.urlopen", side_effect=fake_urlopen):
                d1 = sc_mod._http_get_json("https://example.com/v1/models")
                d2 = sc_mod._http_get_json("https://example.com/v1/models")

            self.assertEqual(calls["n"], 2)
            self.assertEqual(seen_if_none_match, ["", '"etag-v1"'])
            self.assertEqual(d1, {"data": [{"id": "qwen/qwen4-max"}]})
            self.assertEqual(d2, {"data": [{"id": "qwen/qwen4-max"}]})

    def test_unreadable_disk_during_merge_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "baseline.json"
            with patch.object(sc_mod, "BASELINES_FILE", path):
                snapshot = sc_mod._load_baselines()
                snapshot["new"] = 1
                for bad in (b"{", b"[]", b"null"):
                    with self.subTest(bad=bad):
                        path.write_bytes(bad)
                        with self.assertRaises(ValueError):
                            sc_mod._save_baselines(snapshot)
                        self.assertEqual(path.read_bytes(), bad)

    def test_task_merge_matches_isolated_json_reference(self) -> None:
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        original = {"nested": {"ids": []}, "typed": 1}

        def mutate(state, op):
            if op == "append":
                state["nested"]["ids"].append("x")
            elif op == "delete":
                del state["nested"]
            elif op == "bool":
                state["typed"] = True
            elif op == "new":
                state.update({"b": 2, "a": 1})
            else:
                state["nested"]["ids"].append("discard")
                return [], False
            return [{"id": op}], True

        operations = ("append", "delete", "bool", "new", "discard")
        for ops in itertools.product(operations, repeat=2):
            with self.subTest(ops=ops):
                expected, expected_cards = copy.deepcopy(original), []
                for op in ops:
                    isolated = copy.deepcopy(original)
                    cards, changed = mutate(isolated, op)
                    if changed:
                        expected_cards.extend(cards)
                        for k in original.keys() - isolated.keys():
                            expected.pop(k, None)
                        for k, v in isolated.items():
                            if k not in original or json.dumps(v) != json.dumps(original[k]):
                                expected[k] = v
                actual = copy.deepcopy(original)
                tasks = [(op, lambda b, op=op: mutate(b, op)) for op in ops]
                result = scanner._run_parallel_subscanners(actual, tasks, 2, "property")
                self.assertEqual(result, (expected_cards, bool(expected_cards)))
                self.assertEqual(json.dumps(actual), json.dumps(expected))

    def test_invariant_parallel_subscanner_runner_collapses_wall_time(self) -> None:
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {"seed": [1]}

        def _make_slow_task(idx: int):
            def _fn(b: dict):
                time.sleep(0.12)
                b[f"k_{idx}"] = idx
                return [{"id": f"c-{idx}", "scanner": "gateway-radar"}], True

            return f"task-{idx}", _fn

        tasks = [_make_slow_task(i) for i in range(8)]
        t0 = time.monotonic()
        cards, changed = scanner._run_parallel_subscanners(baselines, tasks, max_workers=8, log_prefix="Test")
        elapsed = time.monotonic() - t0

        # Sequential would take >= 0.96s; 8-way parallel finishes in ~0.13-0.35s
        self.assertTrue(changed)
        self.assertEqual(len(cards), 8)
        self.assertLess(elapsed, 0.55)
        for i in range(8):
            self.assertEqual(baselines[f"k_{i}"], i)

    def test_google_discovery_and_interactions_schema_radar_seed_and_diff(self) -> None:
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {}

        state_phase = {"n": 1}

        def fake_get_json(url: str, timeout: int = 18, **kwargs):
            if "generativelanguage.googleapis.com/$discovery/rest?version=v1alpha" in url:
                return {
                    "revision": "20261206",
                    "schemas": {
                        "ThinkingConfig": {
                            "properties": {
                                "thinkingLevel": {
                                    "type": "string",
                                    "enum": ["THINKING_LEVEL_UNSPECIFIED", "MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"],
                                }
                            }
                        }
                    },
                }
            if "generativelanguage.googleapis.com/$discovery/rest?version=v1beta" in url:
                enums = ["THINKING_LEVEL_UNSPECIFIED", "MINIMAL", "LOW", "MEDIUM", "HIGH", "XHIGH"]
                rev = "20261206"
                if state_phase["n"] >= 3:
                    enums = [*enums, "MAX"]
                    rev = "20261208"
                return {
                    "revision": rev,
                    "schemas": {
                        "ThinkingConfig": {
                            "properties": {
                                "thinkingLevel": {"type": "string", "enum": enums}
                            }
                        }
                    },
                }
            if "aiplatform.googleapis.com/$discovery/rest?version=v1beta1" in url:
                desc = "The models gemini-4-carbon, gemini-4-argon, and gemini-4-hydrogen accept LOW, MEDIUM, HIGH, and XHIGH."
                if state_phase["n"] >= 3:
                    desc += " The model gemini-4-xenon accepts MAX."
                return {
                    "revision": "20261201" if state_phase["n"] < 3 else "20261208",
                    "schemas": {
                        "HarborCodingAgent": {"properties": {"agentModelConfig": {"description": desc}}},
                        "ThinkingConfig": {
                            "properties": {
                                "thinkingLevel": {
                                    "type": "string",
                                    "enum": ["THINKING_LEVEL_UNSPECIFIED", "LOW", "MEDIUM", "HIGH", "MINIMAL", "XHIGH"],
                                }
                            }
                        },
                    },
                }
            return {}

        def fake_get_text(url: str, timeout: int = 12, **kwargs) -> str:
            return "| gemini-4-neon | On (high) | low, medium, high, xhigh |\n| gemini-4-hydrogen | On (high) | low, medium, high, xhigh |\n"

        def fake_urlopen(req, timeout=10):
            supported = "'minimal', 'low', 'medium', 'high', 'xhigh', 'max'"
            if state_phase["n"] >= 3:
                supported += ", 'ultra'"
            body = json.dumps(
                {
                    "error": {
                        "message": f"The value '__modelpulse_enum_probe__' is not supported for 'generation_config.thinking_level'. Supported values: {supported}.",
                        "code": "invalid_request",
                    }
                }
            ).encode("utf-8")
            fp = io.BytesIO(body)
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, fp)

        with patch.object(sc_mod, "_http_get_json", side_effect=fake_get_json), patch.object(
            sc_mod, "_http_get_text", side_effect=fake_get_text
        ), patch("urllib.request.urlopen", side_effect=fake_urlopen), patch.dict(
            "os.environ", {"GEMINI_API_KEY": "fake-test-key"}, clear=False
        ):
            # Phase 1: Silent first-run bootstrap (0 cards)
            cards1, ch1 = scanner._scan_google_discovery_schemas(baselines, known_canon=set())
            self.assertTrue(ch1)
            self.assertEqual(cards1, [])
            self.assertIn("max", baselines["google_schema_radar"]["thinking_levels"]["gemini-interactions-wire"])
            self.assertNotIn("MAX", baselines["google_schema_radar"]["thinking_levels"]["generativelanguage-v1beta"])

            # Expire cooldown so Phase 2 tests full upstream idempotency
            baselines["google_schema_radar"]["last_checked_at"] = "2026-12-01T00:00:00+00:00"
            state_phase["n"] = 2
            cards2, _ = scanner._scan_google_discovery_schemas(baselines, known_canon=set())
            self.assertEqual(cards2, [])

            # Phase 3: MAX un-gated in v1beta Discovery, 'ultra' added to Interactions, and gemini-4-xenon added to Vertex AI schema
            baselines["google_schema_radar"]["last_checked_at"] = "2026-12-01T00:00:00+00:00"
            state_phase["n"] = 3
            cards3, ch3 = scanner._scan_google_discovery_schemas(baselines, known_canon=set())
            self.assertTrue(ch3)
            titles = [c["title"] for c in cards3]
            self.assertTrue(any("MAX" in t for t in titles), f"Expected MAX enum card in {titles}")
            self.assertTrue(any("ultra" in t for t in titles), f"Expected ultra wire card in {titles}")
            self.assertTrue(any("Gemini 4 Xenon" in t for t in titles), f"Expected Gemini 4 Xenon model card in {titles}")
            for c in cards3:
                self.assertIn("+++", c.get("evidence_diff", ""))

    def test_prefixed_container_tag_provider_inference(self) -> None:
        from tracker.extractor import infer_provider

        cases = [
            ("dev-glm53-agentx", "zai"),
            ("dev-cu13-glm53-agentx", "zai"),
            ("nightly-qwen4-35b", "qwen"),
            ("rc-deepseek-v4", "deepseek"),
            ("sglang-kimi-k3", "kimi"),
            ("npu-minimax-h3", "minimax"),
            ("canary-gemini-4-xenon", "google"),
        ]
        for tag, expected_slug in cases:
            self.assertEqual(infer_provider(tag)["slug"], expected_slug, f"Wrong provider for {tag}")

    def test_gemini_4_neon_r_and_krypton_watchlist(self):
        from tracker.extractor import (
            clean_go_model_id,
            extract_models_from_bytes,
            extract_models_from_text,
            humanize_model_id,
            infer_provider,
        )
        from tracker.novelty import ReleasedCatalog
        from tracker.scanners import HighAlphaLeakChannelsScanner, group_models_by_family

        # 1. -r suffix must survive Go .rodata & delimited extraction (never truncated to gemini-4-neon)
        self.assertEqual(clean_go_model_id("gemini-4-neon-r", allow_unknown_tail=False), "gemini-4-neon-r")
        self.assertEqual(clean_go_model_id("gemini-4-neon-r", allow_unknown_tail=True), "gemini-4-neon-r")
        self.assertEqual(clean_go_model_id("gemini-4-krypton-xhigh", allow_unknown_tail=False), "gemini-4-krypton-xhigh")
        self.assertEqual(clean_go_model_id("krypton-r", allow_unknown_tail=False), "krypton-r")

        blob = b"prefix\x00gemini-4-neon-rgemini-4-krypton-xhighkrypton-r\x00suffix"
        extracted = extract_models_from_bytes(blob)
        self.assertIn("gemini-4-neon-r", extracted)
        self.assertIn("gemini-4-krypton-xhigh", extracted)
        self.assertIn("krypton-r", extracted)

        txt_extracted = extract_models_from_text('model="gemini-4-neon-r" alt="gemini-4-krypton"')
        self.assertIn("gemini-4-neon-r", txt_extracted)
        self.assertIn("gemini-4-krypton", txt_extracted)

        # 2. Provider inference, display naming, family grouping, and novelty preservation
        for mid in ("gemini-4-neon-r", "gemini-4-krypton", "gemini-4-krypton-xhigh"):
            self.assertEqual(infer_provider(mid)["slug"], "google", f"Expected google for {mid}")
        self.assertEqual(humanize_model_id("gemini-4-neon-r"), "Gemini 4 Neon R")

        groups = group_models_by_family({"gemini-4-neon", "gemini-4-neon-r", "gemini-4-krypton"})
        self.assertIn("gemini-4-neon-r", groups)
        self.assertIn("gemini-4-krypton", groups)

        cat = ReleasedCatalog({"gemini-4-neon": "2026-11-15"})
        self.assertIsNone(cat.released_on("gemini-4-neon-r"))
        self.assertIsNone(cat.released_on("gemini-4-krypton"))

        self.assertTrue(HighAlphaLeakChannelsScanner.PR_UNRELEASED_ID_RE.search("add support for gemini-4-neon-r and krypton-xhigh"))

    def test_lmarena_image_routes_and_extended_rsc_models(self) -> None:
        from tracker.card_renderer import render_alert_card_png
        from tracker.scanners import LmArenaScanner

        urls = set(LmArenaScanner.ARENA_URLS)
        for expected in (
            "https://arena.ai/image",
            "https://arena.ai/text-to-image",
            "https://arena.ai/image-edit",
            "https://arena.ai/video",
            "https://arena.ai/leaderboard/text-to-image",
            "https://arena.ai/leaderboard/image-edit",
        ):
            self.assertIn(expected, urls)

        # Ensure imageModels / codeModels / models RSC arrays parse cleanly while filtering non-model dicts
        rsc_payload = (
            '1:{"imageModels":[{"publicName":"gemini-nano-banana-3","organization":"google",'
            '"id":"01a25264-cf5f-732d-80f1-19eb017bf0a2"}],"models":[{"foo":"bar"},'
            '{"publicName":"gemini-4-neon","provider":"googleVertex","id":"01a253a8-c79f-7f9a-b4cc-3d6e6aa197ae"}]}'
        )
        parsed = LmArenaScanner._extract_models_from_html("", rsc_stream=rsc_payload)
        names = [m.get("publicName") for m in parsed]
        self.assertIn("gemini-nano-banana-3", names)
        self.assertIn("gemini-4-neon", names)
        self.assertEqual(len(parsed), 2)

        # Ensure checkpoint-swap PNG card renders cleanly with prev_uuid
        png = render_alert_card_png(
            {
                "provider_slug": "google",
                "provider_name": "Google",
                "kind": "leak",
                "title": "Gemini 4 Neon Checkpoint Swap",
                "first_source": "Arena Code (/code)",
                "updated_at": "2026-12-08T03:18:19Z",
                "models": [
                    {
                        "id": "gemini-4-neon",
                        "uuid": "01a253a8-c79f-7f9a-b4cc-3d6e6aa197ae",
                        "minted_at": "2026-12-08 03:18:19 UTC",
                        "prev_uuid": "01a23ff8-8f85-7ff5-9ad0-5e9b1fe9deab",
                    }
                ],
            }
        )
        self.assertIsNotNone(png)
        self.assertGreater(len(png or b""), 5000)


if __name__ == "__main__":
    unittest.main()
