"""
CLI entrypoint for the @StatsWire Day-0 Canary Eval Suite & Silent Checkpoint Drift Monitor.

Examples:
  python -m evals.run --model gemini-4-neon --provider google
  python -m evals.run --model gemini-4-neon --model gpt-6.2-astra --card eval_compare.png
  python -m evals.run --model gemini-4-neon --drift-check --drift-card drift.png
  python -m evals.run --model mock-frontier --provider mock --no-save
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import pathlib
import statistics
import sys
import time
from typing import Any, Dict, List, Optional

from .card import render_drift_card_png, render_eval_card_png
from .drift import detect_checkpoint_drift, export_dashboard_evals, load_model_history, save_run
from .providers import call_model, infer_provider
from .tasks import CANARY_TASKS, CATEGORIES, CanaryTask, verify_task


def run_eval_for_model(
    model: str,
    provider: Optional[str] = None,
    *,
    categories: Optional[List[str]] = None,
    workers: int = 2,
    delay: float = 0.0,
    temperature: float = 0.0,
    input_price: Optional[float] = None,
    output_price: Optional[float] = None,
) -> Dict[str, Any]:
    prov = provider or infer_provider(model)
    tasks = [t for t in CANARY_TASKS if not categories or t.category in categories]

    def _run_one(task: CanaryTask) -> Dict[str, Any]:
        if delay > 0:
            time.sleep(delay)
        res = call_model(
            prov,
            model,
            task.prompt,
            task_id=task.task_id,
            temperature=temperature,
            input_price_per_1m=input_price,
            output_price_per_1m=output_price,
        )
        if res.error:
            passed, detail = False, res.error
        else:
            passed, detail = verify_task(task, res.text)
        return {
            "task_id": task.task_id,
            "category": task.category,
            "title": task.title,
            "passed": passed,
            "api_error": bool(res.error),
            "detail": detail,
            "latency_ms": res.latency_ms,
            "input_tokens": res.input_tokens,
            "output_tokens": res.output_tokens,
            "output_chars": len(res.text),
            "cost_usd": res.cost_usd,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(_run_one, tasks))

    passed_n = sum(1 for r in results if r["passed"])
    api_err_n = sum(1 for r in results if r.get("api_error"))
    total_n = len(results)
    score_pct = round((passed_n / total_n) * 100.0, 2) if total_n else 0.0
    latencies = [float(r["latency_ms"]) for r in results if r["latency_ms"] > 0]
    med_lat = round(statistics.median(latencies), 1) if latencies else 0.0
    total_cost = round(sum(float(r["cost_usd"]) for r in results), 6)
    cps = round(total_cost / passed_n, 6) if passed_n > 0 else 0.0

    cat_stats: Dict[str, Dict[str, Any]] = {}
    for cat in CATEGORIES:
        c_rows = [r for r in results if r["category"] == cat]
        if not c_rows:
            continue
        c_pass = sum(1 for r in c_rows if r["passed"])
        cat_stats[cat] = {
            "passed": c_pass,
            "total": len(c_rows),
            "score_pct": round((c_pass / len(c_rows)) * 100.0, 1),
        }

    return {
        "suite": "StatsWire Day-0 Canary Eval v1",
        "model": model,
        "provider": prov,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "temperature": temperature,
        "passed": passed_n,
        "api_errors": api_err_n,
        "total": total_n,
        "score_pct": score_pct,
        "median_latency_ms": med_lat,
        "total_cost_usd": total_cost,
        "cost_per_solved_usd": cps,
        "categories": cat_stats,
        "tasks": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Run @StatsWire Day-0 Canary Eval Suite & Drift Monitor")
    ap.add_argument("--model", action="append", required=True, help="Model ID to evaluate (repeatable)")
    ap.add_argument("--provider", default=None, help="Explicit provider: google|openai|anthropic|xai|openrouter|mock")
    ap.add_argument("--category", action="append", choices=list(CATEGORIES), help="Filter to specific categories")
    ap.add_argument("--workers", type=int, default=2, help="Parallel task workers")
    ap.add_argument("--delay", type=float, default=0.0, help="Optional per-task sleep seconds for free-tier RPM limits")
    ap.add_argument("--input-price", type=float, default=None, help="Override input $/1M tokens")
    ap.add_argument("--output-price", type=float, default=None, help="Override output $/1M tokens")
    ap.add_argument("--card", default="", help="Optional output PNG path for comparison card")
    ap.add_argument("--drift-check", action="store_true", help="Compare against prior saved run for silent checkpoint drift")
    ap.add_argument("--drift-card", default="", help="Optional output PNG path for drift alert card")
    ap.add_argument("--no-save", action="store_true", help="Do not persist run JSON or update docs/data/evals.json")
    ap.add_argument("--json", action="store_true", help="Print full JSON summary to stdout")
    args = ap.parse_args(argv)

    all_runs: List[Dict[str, Any]] = []
    drift_reports: List[Dict[str, Any]] = []

    for model in args.model:
        prior_runs = load_model_history(model) if args.drift_check else []
        run_rec = run_eval_for_model(
            model,
            provider=args.provider,
            categories=args.category,
            workers=args.workers,
            delay=args.delay,
            input_price=args.input_price,
            output_price=args.output_price,
        )
        if run_rec["total"] > 0 and run_rec.get("api_errors", 0) > max(2, run_rec["total"] // 10):
            first_err = next((t.get("detail", "") for t in (run_rec.get("tasks") or []) if t.get("api_error")), "API error")
            print(
                f"[eval] SKIPPING {model}: {run_rec['api_errors']}/{run_rec['total']} tasks hit API/billing errors ({first_err[:240]})",
                file=sys.stderr,
            )
            continue
        all_runs.append(run_rec)
        if not args.no_save:
            saved = save_run(run_rec)
            print(f"[eval] saved {saved}", file=sys.stderr)
        if args.drift_check and prior_runs:
            drift = detect_checkpoint_drift(prior_runs[-1], run_rec)
            drift_reports.append(drift)
            print(
                f"[drift] {model}: {drift['baseline_score_pct']:.1f}% -> {drift['latest_score_pct']:.1f}% "
                f"({drift['score_delta_pct']:+.1f}) drift={drift['drift_detected']} signals={drift['signals']}",
                file=sys.stderr,
            )

    if not args.no_save and all_runs:
        export_dashboard_evals()

    if args.card:
        png = render_eval_card_png(all_runs)
        if png:
            pathlib.Path(args.card).write_bytes(png)
            print(f"[eval] rendered comparison card -> {args.card} ({len(png)} bytes)", file=sys.stderr)

    if args.drift_card and drift_reports:
        png = render_drift_card_png(drift_reports[0])
        if png:
            pathlib.Path(args.drift_card).write_bytes(png)
            print(f"[eval] rendered drift card -> {args.drift_card} ({len(png)} bytes)", file=sys.stderr)

    if args.json:
        print(json.dumps({"runs": all_runs, "drifts": drift_reports}, indent=2))
    else:
        for r in all_runs:
            cats_s = "  ".join(f"{k}={v['score_pct']:.0f}%" for k, v in (r.get("categories") or {}).items())
            print(
                f"{r['model']:28s} | {r['score_pct']:5.1f}% ({r['passed']}/{r['total']}) "
                f"| lat={r['median_latency_ms']:.0f}ms | $/solved=${r['cost_per_solved_usd']:.4f} | {cats_s}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
