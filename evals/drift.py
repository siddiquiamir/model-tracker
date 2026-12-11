"""
Immutable eval run storage, Silent Checkpoint Drift Detector, and ModelPulse docs/data/evals.json exporter.
"""

from __future__ import annotations

import json
import pathlib
import re
import statistics
from typing import Any, Dict, List, Optional

from .metrics import latency, publishable, score_tasks, summarize
from .tasks import CANARY_TASKS, CATEGORIES

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT_DIR / "evals" / "results"
DOCS_EVALS_FILE = ROOT_DIR / "docs" / "data" / "evals.json"


def model_slug(model: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", (model or "unknown").lower()).strip("-.") or "unknown"


def save_run(run_record: Dict[str, Any], results_dir: pathlib.Path = RESULTS_DIR) -> pathlib.Path:
    if not publishable(run_record):
        raise ValueError("Cannot persist a run with no tasks or more than 10% API failures")
    slug = model_slug(str(run_record.get("model") or "unknown"))
    ts = re.sub(r"[^0-9A-Za-z_-]+", "-", str(run_record.get("timestamp") or "run")).strip("-")
    out_dir = results_dir / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{ts}.json"
    with path.open("x", encoding="utf-8") as f:
        f.write(json.dumps(run_record, indent=2) + "\n")
    return path


def load_model_history(model: str, results_dir: pathlib.Path = RESULTS_DIR) -> List[Dict[str, Any]]:
    slug = model_slug(model)
    d = results_dir / slug
    if not d.exists():
        return []
    runs: List[Dict[str, Any]] = []
    for p in sorted(d.glob("*.json")):
        try:
            runs.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    runs.sort(key=lambda r: str(r.get("timestamp") or ""))
    return runs


def detect_checkpoint_drift(
    baseline_run: Dict[str, Any],
    latest_run: Dict[str, Any],
    *,
    latency_threshold_pct: float = 25.0,
    verbosity_threshold_pct: float = 30.0,
) -> Dict[str, Any]:
    """
    Compare two deterministic runs of the same model to surface silent checkpoint swaps:
      - score_delta_pct: percentage-point score change
      - regressions:     tasks that flipped PASS -> FAIL
      - improvements:    tasks that flipped FAIL -> PASS
      - latency_delta_pct / verbosity_delta_pct: median latency & output-length shifts
    """
    base_tasks = {t["task_id"]: t for t in (baseline_run.get("tasks") or [])}
    curr_tasks = {t["task_id"]: t for t in (latest_run.get("tasks") or [])}

    def same_task(a, b):
        a_hash = (a.get("trace") or {}).get("prompt_sha256")
        b_hash = (b.get("trace") or {}).get("prompt_sha256")
        return a.get("category") == b.get("category") and not (a_hash and b_hash and a_hash != b_hash)

    comparable = (
        publishable(baseline_run) and publishable(latest_run)
        and all(k in baseline_run and k in latest_run and baseline_run[k] == latest_run[k]
                for k in ("suite", "model", "provider", "temperature"))
        and base_tasks.keys() == curr_tasks.keys()
        and len(base_tasks) == len(baseline_run["tasks"]) == len(latest_run["tasks"])
        and all(same_task(base_tasks[t], curr_tasks[t]) for t in base_tasks)
    )
    shared = sorted(t for t in base_tasks if not base_tasks[t].get("api_error")
                    and not curr_tasks[t].get("api_error")) if comparable else []

    regressions: List[str] = []
    improvements: List[str] = []
    for tid in shared:
        bp = bool(base_tasks[tid].get("passed"))
        cp = bool(curr_tasks[tid].get("passed"))
        if bp and not cp:
            regressions.append(tid)
        elif not bp and cp:
            improvements.append(tid)

    base_rows, curr_rows = [base_tasks[t] for t in shared], [curr_tasks[t] for t in shared]
    base_score = score_tasks(base_rows)["score_pct"]
    curr_score = score_tasks(curr_rows)["score_pct"]
    score_delta = round(curr_score - base_score, 2)

    base_lat = latency(base_rows)
    curr_lat = latency(curr_rows)
    lat_delta_pct = round(((curr_lat - base_lat) / base_lat) * 100.0, 1) if base_lat > 0 else 0.0

    base_chars = statistics.median([int(t.get("output_chars") or 0) for t in base_rows] or [0])
    curr_chars = statistics.median([int(t.get("output_chars") or 0) for t in curr_rows] or [0])
    verb_delta_pct = round(((curr_chars - base_chars) / base_chars) * 100.0, 1) if base_chars > 0 else 0.0

    signals: List[str] = []
    if regressions or improvements:
        signals.append(f"task_flips:+{len(improvements)}/-{len(regressions)}")
    if abs(lat_delta_pct) >= latency_threshold_pct:
        signals.append(f"latency:{lat_delta_pct:+.1f}%")
    if abs(verb_delta_pct) >= verbosity_threshold_pct:
        signals.append(f"verbosity:{verb_delta_pct:+.1f}%")

    drift_detected = bool(regressions or improvements or abs(lat_delta_pct) >= latency_threshold_pct or abs(verb_delta_pct) >= verbosity_threshold_pct)
    return {
        "model": latest_run.get("model"),
        "provider": latest_run.get("provider"),
        "baseline_timestamp": baseline_run.get("timestamp"),
        "latest_timestamp": latest_run.get("timestamp"),
        "shared_tasks": len(shared),
        "comparable": bool(shared),
        "baseline_score_pct": base_score,
        "latest_score_pct": curr_score,
        "score_delta_pct": score_delta,
        "regressions": regressions,
        "improvements": improvements,
        "baseline_latency_ms": base_lat,
        "latest_latency_ms": curr_lat,
        "latency_delta_pct": lat_delta_pct,
        "verbosity_delta_pct": verb_delta_pct,
        "drift_detected": drift_detected,
        "signals": signals,
    }


def latest_comparison(history, latest):
    for previous in reversed(history):
        report = detect_checkpoint_drift(previous, latest)
        if report["comparable"]:
            return report
    return None


def export_dashboard_evals(
    results_dir: pathlib.Path = RESULTS_DIR,
    out_file: pathlib.Path = DOCS_EVALS_FILE,
) -> Dict[str, Any]:
    """Aggregate latest run + drift report per model into docs/data/evals.json."""
    models_summary: List[Dict[str, Any]] = []
    drifts: List[Dict[str, Any]] = []
    if results_dir.exists():
        for model_dir in sorted(results_dir.iterdir()):
            if not model_dir.is_dir():
                continue
            runs = [r for r in load_model_history(model_dir.name, results_dir=results_dir) if publishable(r)]
            if not runs:
                continue
            latest = {**runs[-1], **summarize(runs[-1]["tasks"])}
            entry = {
                "model": latest.get("model"),
                "slug": model_dir.name,
                "provider": latest.get("provider"),
                "timestamp": latest.get("timestamp"),
                "score_pct": latest.get("score_pct"),
                "passed": latest.get("passed"),
                "total": latest.get("total"),
                "attempted": latest["attempted"],
                "api_errors": latest["api_errors"],
                "categories": latest.get("categories") or {},
                "median_latency_ms": latest.get("median_latency_ms"),
                "total_cost_usd": latest.get("total_cost_usd"),
                "cost_per_solved_usd": latest.get("cost_per_solved_usd"),
                "run_count": len(runs),
            }
            drift = latest_comparison(runs[:-1], latest)
            if drift:
                entry["drift"] = drift
                if drift["drift_detected"]:
                    drifts.append(drift)
            models_summary.append(entry)

    models_summary.sort(key=lambda x: (-float(x.get("score_pct") or 0.0), float(x.get("median_latency_ms") or 0.0)))
    doc = {
        "suite": "StatsWire Day-0 Canary Eval v1",
        "task_count": len(CANARY_TASKS),
        "categories": list(CATEGORIES),
        "models": models_summary,
        "drift_alerts": drifts,
    }
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc
