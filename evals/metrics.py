"""Scoring rules shared by new runs and the read-only projection of legacy history."""

import statistics


def publishable(run):
    rows = run.get("tasks") or []
    errors = sum(bool(r.get("api_error")) for r in rows)
    return bool(rows) and errors == run.get("api_errors", errors) and 10 * errors <= len(rows)


def score_tasks(rows):
    scored = [r for r in rows if not r.get("api_error")]
    passed = sum(bool(r["passed"]) for r in scored)
    return {
        "attempted": len(rows),
        "api_errors": len(rows) - len(scored),
        "total": len(scored),
        "passed": passed,
        "score_pct": round(100 * passed / len(scored), 2) if scored else 0.0,
    }


def latency(rows):
    times = [r["latency_ms"] for r in rows if not r.get("api_error") and r.get("latency_ms", 0) > 0]
    return round(statistics.median(times), 1) if times else 0.0


def summarize(rows):
    return {
        **score_tasks(rows),
        "median_latency_ms": latency(rows),
        "categories": {
            cat: score_tasks([r for r in rows if r["category"] == cat])
            for cat in dict.fromkeys(r["category"] for r in rows)
        },
    }
