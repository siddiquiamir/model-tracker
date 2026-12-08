"""Regression tests for Feature #2 (multi-leaderboard eval scanner) and Feature #3 (StatsWire Day-0 Canary Eval Suite)."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from evals.card import render_drift_card_png, render_eval_card_png
from evals.drift import detect_checkpoint_drift, export_dashboard_evals, load_model_history, save_run
from evals.run import run_eval_for_model
from evals.tasks import CANARY_TASKS, CATEGORIES
from tracker.card_renderer import render_alert_card_png
from tracker.scanners import HighAlphaLeakChannelsScanner
from tracker.stories import build_stories


class TestEvalLeaderboardsAndCanarySuite(unittest.TestCase):
    def test_terminal_bench_arc_and_livebench_parsers_and_diff(self) -> None:
        tb_html = (
            r'{"display_date":"Nov 17, 2026","agent_display":{"url":"https://a","label":"Codex"},'
            r'"model_display":{"url":"https://b","label":"GPT-6.2 Astra"},"reasoning_effort":"max",'
            r'"metrics":{"accuracy":62.12,"total_cost_usd":1409.14}}'
            r'{"display_date":"Nov 18, 2026","agent_display":{"url":"https://a","label":"Antigravity CLI"},'
            r'"model_display":{"url":"https://b","label":"Gemini 4 Neon"},"reasoning_effort":"xhigh",'
            r'"metrics":{"accuracy":64.55,"total_cost_usd":1200.00}}'
        )
        tb_rows = HighAlphaLeakChannelsScanner._parse_terminal_bench_html(tb_html)
        self.assertEqual(len(tb_rows), 2)
        self.assertEqual(tb_rows[0]["name"], "Gemini 4 Neon (xhigh)")
        self.assertEqual(tb_rows[0]["score"], 64.55)

        arc_html = (
            '<div data-model-key="[&quot;ARC Prize&quot;,&quot;Human Panel&quot;,&quot;2026-12-01&quot;]" class="leaderboard-model-card">'
            '<td></td><td>2026-12-01</td><td>100%</td><td>100%</td><td>—</td></div>'
            '<div data-model-key="[&quot;OpenAI&quot;,&quot;GPT-6.2 Astra&quot;,&quot;2026-11-17T00:00:00Z&quot;]" class="leaderboard-model-card">'
            '<td></td><td>2026-11-17</td><td>98.5%</td><td>95.8%</td><td>70.3%</td></div>'
            '<div data-model-key="[&quot;Google&quot;,&quot;Gemini 4 Neon&quot;,&quot;2026-11-18T00:00:00Z&quot;]" class="leaderboard-model-card">'
            '<td></td><td>2026-11-18</td><td>98.5%</td><td>93.8%</td><td>—</td></div></div>'
        )
        arc_rows = HighAlphaLeakChannelsScanner._parse_arc_agi_html(arc_html)
        self.assertEqual([r["name"] for r in arc_rows], ["GPT-6.2 Astra", "Gemini 4 Neon"])
        self.assertEqual(arc_rows[0]["score"], 95.8)

        lb_csv = "model,long_agentic,coding\ngemini-4-neon,90.0,85.0\ngpt-6.2-astra,88.0,82.0\n"
        lb_cats = {"Long Agentic": ["long_agentic"], "Coding": ["coding"], "_overall_weights": {"Long Agentic": 2.0, "Coding": 1.0}}
        lb_rows = HighAlphaLeakChannelsScanner._parse_livebench_csv(lb_csv, lb_cats)
        self.assertEqual(len(lb_rows), 2)
        self.assertEqual(lb_rows[0]["model"], "gemini-4-neon")
        self.assertAlmostEqual(lb_rows[0]["score"], 88.33, places=2)

        # Verify story propagation + Retina PNG card honors dynamic leaderboard_source & leaderboard_unit
        card = {
            "id": "eval-lb-terminal-bench-test1234",
            "category": "benchmark",
            "scanner": "eval-leaderboards",
            "title": "Terminal-Bench — Agentic Coding · Top 20",
            "leaderboard_title": "Terminal-Bench — Agentic Coding · Top 20",
            "leaderboard_source": "tbench.ai",
            "leaderboard_unit": "%",
            "leaderboard_top20": [
                {"rank": 1, "name": "Gemini 4 Neon (xhigh)", "slug": "gemini-4-neon-xhigh", "score": 64.55, "is_new": True, "delta": 0},
                {"rank": 2, "name": "GPT-6.2 Astra (max)", "slug": "gpt-6-2-astra-max", "score": 62.12, "is_new": False, "delta": -1},
            ],
            "models": [{"id": "Gemini 4 Neon (xhigh)", "name": "Gemini 4 Neon (xhigh) (#1 · 64.55%)"}],
            "provider_name": "EVAL LEADERBOARD",
            "provider_slug": "benchmark",
            "detected_at": "2026-12-08T13:30:00+00:00",
        }
        from tracker.novelty import ReleasedCatalog
        from tracker.pricing import PricingCatalog

        stories = build_stories(
            [card],
            catalog=ReleasedCatalog.from_models_dev({}),
            pricing_catalog=PricingCatalog({}),
        )
        self.assertEqual(len(stories), 1)
        self.assertEqual(stories[0]["leaderboard_source"], "tbench.ai")
        self.assertEqual(stories[0]["leaderboard_unit"], "%")
        png = render_alert_card_png(stories[0])
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG"))

    def test_canary_eval_suite_all_24_tasks_drift_and_cards(self) -> None:
        self.assertEqual(len(CANARY_TASKS), 24)
        for cat in CATEGORIES:
            self.assertEqual(sum(1 for t in CANARY_TASKS if t.category == cat), 6)

        base_run = run_eval_for_model("gemini-4-neon", provider="mock", workers=4)
        deg_run = run_eval_for_model("gemini-4-neon-degraded", provider="mock", workers=4)
        self.assertEqual(base_run["passed"], 24)
        self.assertEqual(base_run["score_pct"], 100.0)
        self.assertEqual(deg_run["passed"], 22)

        # Simulate silent checkpoint drift on the same model name
        deg_same = {**deg_run, "model": "gemini-4-neon", "timestamp": "2026-12-09T00:00:00+00:00"}
        drift = detect_checkpoint_drift(base_run, deg_same)
        self.assertTrue(drift["drift_detected"])
        self.assertEqual(len(drift["regressions"]), 2)
        self.assertGreater(drift["latency_delta_pct"], 50.0)

        with tempfile.TemporaryDirectory() as td:
            res_dir = pathlib.Path(td) / "results"
            out_json = pathlib.Path(td) / "evals.json"
            save_run(base_run, results_dir=res_dir)
            save_run(deg_same, results_dir=res_dir)
            hist = load_model_history("gemini-4-neon", results_dir=res_dir)
            self.assertEqual(len(hist), 2)
            doc = export_dashboard_evals(results_dir=res_dir, out_file=out_json)
            self.assertEqual(len(doc["models"]), 1)
            self.assertEqual(len(doc["drift_alerts"]), 1)

        eval_png = render_eval_card_png([base_run, deg_run])
        drift_png = render_drift_card_png(drift)
        self.assertIsNotNone(eval_png)
        self.assertTrue(eval_png.startswith(b"\x89PNG"))
        self.assertIsNotNone(drift_png)
        self.assertTrue(drift_png.startswith(b"\x89PNG"))


if __name__ == "__main__":
    unittest.main()
