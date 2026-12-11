"""ModelPulse CLI & Local Dashboard Server (zero external dependencies)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

socket.setdefaulttimeout(45)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from tracker.engine import DOCS_FEED_FILE, FEED_FILE, ROOT_DIR, TrackerEngine
from tracker.scanners import BASELINES_FILE

DOCS_DIR = ROOT_DIR / "docs"

# Keys whose values churn on every scan without representing new findings.
# Stripped before hashing feed/baseline content for publish gating, so a
# timestamp-only rewrite does not produce an empty commit.
_VOLATILE_FEED_KEYS = {
    "generated_at", "scan_completed_at", "last_checked", "checked_at",
    "last_scan_at", "next_retry_at", "new_in_this_scan",
    "tracker_observed_at", "observed_at", "updated_at", "scheduled_at",
}


def _strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items() if k not in _VOLATILE_FEED_KEYS}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def _feed_content_digest(root: pathlib.Path, rel_paths) -> str:
    """Stable digest of substantive feed/baseline content (volatile timestamps stripped)."""
    h = hashlib.sha256()
    for rel in rel_paths:
        p = root / rel
        if not p.is_file():
            continue
        h.update(str(rel).encode("utf-8"))
        if p.suffix == ".json":
            try:
                payload = _strip_volatile(json.loads(p.read_text(encoding="utf-8")))
                h.update(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                continue
            except Exception:
                pass
        h.update(p.read_bytes())
    return h.hexdigest()


def _authorized_scan(headers, expected: str) -> bool:
    """Gate POST /api/scan when MODELPULSE_SCAN_TOKEN is set (local mode: always allowed)."""
    if not expected:
        return True
    token = ""
    try:
        token = headers.get("X-ModelPulse-Token") or ""
    except Exception:
        token = ""
    if not token:
        try:
            auth = headers.get("Authorization") or ""
        except Exception:
            auth = ""
        token = auth[7:].strip() if str(auth).lower().startswith("bearer ") else ""
    return hmac.compare_digest(str(token), str(expected))


def _data_only_conflict(paths) -> bool:
    """True when every rebase-conflicted path is generated feed/baseline data."""
    if not paths:
        return False
    prefixes = ("data/", "docs/data/", "docs/feeds/")
    exact = {"docs/feed.json", "docs/feed.xml"}
    return all(p in exact or p.startswith(prefixes) for p in paths)


def _safe_rebase_push(root: pathlib.Path, attempts: int = 3) -> bool:
    """Push HEAD:main, auto-resolving data-only rebase conflicts in favour of the
    freshly scanned local data (`--theirs` during rebase = the local bot commit).
    Code conflicts abort and return False so the caller can retry next cycle
    instead of silently discarding either side with `-X theirs`.
    """
    env = {**os.environ, "GIT_EDITOR": "true"}

    def run(cmd, timeout=120):
        return subprocess.run(cmd, cwd=str(root), capture_output=True, timeout=timeout, env=env)

    for _ in range(attempts):
        if run(["git", "fetch", "-q", "origin", "main"], timeout=60).returncode != 0:
            return False
        behind = run(["git", "rev-list", "--count", "HEAD..origin/main"], timeout=30)
        behind_n = (behind.stdout.decode("utf-8", "replace").strip() if behind.returncode == 0 else "0")
        if behind_n in ("0", ""):
            return run(["git", "push", "-q", "origin", "HEAD:main"], timeout=120).returncode == 0
        reb = run(["git", "rebase", "origin/main"], timeout=120)
        if reb.returncode == 0:
            if run(["git", "push", "-q", "origin", "HEAD:main"], timeout=120).returncode == 0:
                return True
            continue
        conflicts = run(["git", "diff", "--name-only", "--diff-filter=U"], timeout=30)
        conflict_paths = [ln.strip() for ln in conflicts.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
        if conflict_paths and _data_only_conflict(conflict_paths):
            resolved = True
            for _round in range(3):
                for p in conflict_paths:
                    run(["git", "checkout", "--theirs", "--", p], timeout=30)
                    run(["git", "add", "--", p], timeout=30)
                cont = run(["git", "rebase", "--continue"], timeout=120)
                if cont.returncode == 0:
                    break
                remaining = run(["git", "diff", "--name-only", "--diff-filter=U"], timeout=30)
                conflict_paths = [ln.strip() for ln in remaining.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
                if not conflict_paths or not _data_only_conflict(conflict_paths):
                    resolved = False
                    break
            else:
                resolved = False
            if resolved:
                if run(["git", "push", "-q", "origin", "HEAD:main"], timeout=120).returncode == 0:
                    return True
                continue
        run(["git", "rebase", "--abort"], timeout=30)
        return False
    return False


class ModelPulseHandler(SimpleHTTPRequestHandler):
    """Serves docs/ static files plus live /api/scan and /api/diff endpoints."""

    engine = TrackerEngine(github_user=os.environ.get("GITHUB_USER", "statswire"))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DOCS_DIR), **kwargs)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/diff":
            qs = parse_qs(parsed.query)
            old_ver = (qs.get("old") or [""])[0]
            new_ver = (qs.get("new") or [""])[0]
            try:
                cards = self.engine.custom_antigravity_diff(old_ver, new_ver)
                self._send_json({"cards": cards})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
            return
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            if not _authorized_scan(self.headers, os.environ.get("MODELPULSE_SCAN_TOKEN", "").strip()):
                self._send_json({"error": "Unauthorized"}, status=401)
                return
            try:
                feed = self.engine.run_all_scans(notify_discord=True)
                self._send_json(feed)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)
            return
        self._send_json({"error": "Not found"}, status=404)


def print_cards_cli(cards: list) -> None:
    for card in cards:
        print("=" * 72)
        print(f"  {card['header']}")
        print(f"  {card['title']}  ({card.get('build_label', 'Build')}: {card['build_transition']})")
        print("-" * 72)
        for m in card.get("models", []):
            print(f"  • {m['name']} — {m['id']}")
        print(f"\n  Evidence: {card['evidence']}")
        print(f"  Source:   {card['source_text']}")
        print("=" * 72 + "\n")


def _build_status_summary(feed: dict) -> str:
    stats = feed.get("stats") or {}
    sh = feed.get("source_health") or {}
    items = [
        v
        for val in sh.values()
        if isinstance(val, dict)
        for v in ([val] + list((val.get("subsources") or {}).values()))
    ]
    active = [v for v in items if v.get("status") not in ("disabled", "skipped")]
    ok_cnt = sum(1 for v in active if v.get("status") == "ok" and not v.get("stale"))
    return json.dumps(
        {
            "last_scan": feed.get("generated_at"),
            "scan_completed_at": feed.get("scan_completed_at"),
            "sources_ok": stats.get("sources_ok"),
            "health_ok": ok_cnt,
            "health_total": len(active),
            "stories": stats.get("stories"),
            "mode": stats.get("scan_mode", "full"),
        }
    )


def run_ci_daemon(
    github_user: str,
    loop_minutes: float = 335.0,
    fast_interval: float = 20.0,
    full_interval: float = 180.0,
    publish_interval: float = 1800.0,
) -> None:
    """
    Warm single-process dual-lane CI daemon:
      - Fast lane polls every `fast_interval` seconds on the main loop without cold Python startups.
      - Deep scan runs asynchronously in a background worker thread every `full_interval` seconds
        so fast-lane alerts experience a 0.0s blind window while deep scans are in flight.
    """
    git_lock = threading.Lock()
    state_lock = threading.Lock()
    state = {
        "pending_publish": False,
        "last_publish_ts": time.monotonic() - 240.0,
        "stop": False,
    }

    def _git_out(cmd: list[str], input_bytes: bytes | None = None) -> str:
        res = subprocess.run(cmd, cwd=str(ROOT_DIR), input=input_bytes, capture_output=True, timeout=60, check=True)
        return res.stdout.decode("utf-8", "replace").strip()

    try:
        start_sha = _git_out(["git", "rev-parse", "HEAD"])
    except Exception:
        start_sha = ""

    def _push_heartbeat(feed: dict) -> None:
        if not FEED_FILE.is_file():
            return
        with git_lock:
            try:
                status_bytes = _build_status_summary(feed).encode("utf-8")
                blob_status = _git_out(["git", "hash-object", "-w", "--stdin"], input_bytes=status_bytes)
                blob_feed = _git_out(["git", "hash-object", "-w", str(FEED_FILE.relative_to(ROOT_DIR).as_posix())])
                tree_spec = f"100644 blob {blob_status}\tstatus.json\n100644 blob {blob_feed}\tfeed.json\n".encode("utf-8")
                tree_sha = _git_out(["git", "mktree"], input_bytes=tree_spec)
                commit_sha = _git_out(["git", "commit-tree", tree_sha, "-m", "scanner heartbeat"])
                subprocess.run(
                    ["git", "push", "-q", "-f", "origin", f"{commit_sha}:refs/heads/status"],
                    cwd=str(ROOT_DIR),
                    timeout=60,
                    check=True,
                )
            except Exception as exc:
                print(f"::warning::Heartbeat push failed: {type(exc).__name__}")

    def _publish_if_needed(force: bool = False) -> bool:
        """Commit & push feed/baseline updates to origin/main. Returns True if upstream code changed."""
        with state_lock:
            due = force or state["pending_publish"] or ((time.monotonic() - state["last_publish_ts"]) >= publish_interval)
        if not due:
            return False

        with git_lock:
            paths = ["data/feed.json", "data/seen_ids.json", "data/source_baselines.json", "data/hints.json", "docs/data/feed.json"]
            for extra in ("data/discord_receipts.json", "docs/feed.xml", "docs/feed.json", "docs/feeds"):
                if (ROOT_DIR / extra).exists():
                    paths.append(extra)
            existing_paths = [p for p in paths if (ROOT_DIR / p).exists()]
            if not existing_paths:
                return False
            # Substantive-change gate: scans rewrite generated_at/last_checked on
            # every tick, which used to produce a near-empty commit every cycle.
            # Publish only when content (minus volatile timestamps) actually changed.
            digest_paths = [
                p for p in (
                    "data/feed.json", "data/seen_ids.json", "data/source_baselines.json",
                    "data/hints.json", "data/discord_receipts.json",
                ) if (ROOT_DIR / p).exists()
            ]
            digest_file = ROOT_DIR / ".cache" / "last_published_digest"
            digest = _feed_content_digest(ROOT_DIR, digest_paths)
            if not force:
                try:
                    if digest_file.is_file() and digest_file.read_text(encoding="utf-8").strip() == digest:
                        with state_lock:
                            state["pending_publish"] = False
                            state["last_publish_ts"] = time.monotonic()
                        return False
                except Exception:
                    pass
            subprocess.run(["git", "add", *existing_paths], cwd=str(ROOT_DIR), timeout=30, check=False)
            diff_chk = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=str(ROOT_DIR), timeout=15)
            if diff_chk.returncode == 0:
                with state_lock:
                    state["pending_publish"] = False
                    state["last_publish_ts"] = time.monotonic()
                return False

            pre_sha = _git_out(["git", "rev-parse", "HEAD"])
            subprocess.run(["git", "commit", "-q", "-m", "chore(feed): update detected model diffs"], cwd=str(ROOT_DIR), timeout=30, check=False)
            if not _safe_rebase_push(ROOT_DIR):
                subprocess.run(["git", "reset", "--mixed", "-q", pre_sha], cwd=str(ROOT_DIR), capture_output=True, timeout=15)
                print("::warning::Feed push failed; will retry next cycle.")
                return False

            with state_lock:
                state["pending_publish"] = False
                state["last_publish_ts"] = time.monotonic()
            try:
                digest_file.parent.mkdir(parents=True, exist_ok=True)
                digest_file.write_text(digest, encoding="utf-8")
            except Exception:
                pass

            if start_sha:
                code_diff = subprocess.run(
                    ["git", "diff", "--quiet", start_sha, "HEAD", "--", "tracker/", "server.py", ".github/"],
                    cwd=str(ROOT_DIR),
                    timeout=15,
                )
                if code_diff.returncode != 0:
                    print("Tracker code changed upstream; ending warm daemon so the next run uses the new code.")
                    return True
        return False

    fast_engine = TrackerEngine(github_user=github_user)
    full_engine = TrackerEngine(github_user=github_user)
    end_mono = time.monotonic() + (loop_minutes * 60.0)

    def _deep_scan_worker() -> None:
        next_full = 0.0
        while not state["stop"] and time.monotonic() < end_mono:
            now_m = time.monotonic()
            if now_m < next_full:
                time.sleep(min(1.0, next_full - now_m))
                continue
            t0 = time.monotonic()
            try:
                feed = full_engine.run_all_scans(notify_discord=True, fast_only=False)
                print(f"[ModelPulse:daemon] Deep scan completed in {time.monotonic() - t0:.1f}s ({feed['stats']['new_in_this_scan']} new)", flush=True)
                _push_heartbeat(feed)
                # Baselines mtime alone no longer triggers publishes: every scan
                # rewrites last_checked timestamps, which caused near-empty
                # commits every tick. Baselines flush on new-card publishes, the
                # publish interval, and the final force-publish.
                if feed["stats"]["new_in_this_scan"] > 0:
                    with state_lock:
                        state["pending_publish"] = True
                if _publish_if_needed():
                    with state_lock:
                        state["stop"] = True
                    break
            except Exception as exc:
                print(f"::warning::Deep scan worker warning: {type(exc).__name__}: {exc}", flush=True)
            next_full = time.monotonic() + full_interval

    bg_thread = threading.Thread(target=_deep_scan_worker, name="modelpulse-deep-scan", daemon=True)
    bg_thread.start()

    try:
        while not state["stop"] and time.monotonic() < end_mono:
            iter_t0 = time.monotonic()
            try:
                feed_fast = fast_engine.run_all_scans(notify_discord=True, fast_only=True)
                if feed_fast["stats"]["new_in_this_scan"] > 0:
                    _push_heartbeat(feed_fast)
                    with state_lock:
                        state["pending_publish"] = True
                if _publish_if_needed():
                    with state_lock:
                        state["stop"] = True
                    break
            except Exception as exc:
                print(f"::warning::Fast scan tick warning: {type(exc).__name__}: {exc}", flush=True)

            elapsed = time.monotonic() - iter_t0
            sleep_s = max(1.0, fast_interval - elapsed)
            deadline = time.monotonic() + sleep_s
            while not state["stop"] and time.monotonic() < deadline and time.monotonic() < end_mono:
                time.sleep(min(1.0, deadline - time.monotonic()))
    finally:
        with state_lock:
            state["stop"] = True
        bg_thread.join(timeout=30.0)
        _publish_if_needed(force=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Stats Wire Model Tracker — First-to-Report AI Model & Build Diff Tracker")
    parser.add_argument("--scan", action="store_true", help="Run all scanners once, update feed.json, and exit.")
    parser.add_argument("--fast", action="store_true", help="Run only the fast-lane JSON endpoints (OpenRouter, live /models APIs, public gateways) and exit.")
    parser.add_argument("--daemon", action="store_true", help="Run warm single-process dual-lane CI daemon loop.")
    parser.add_argument("--diff", nargs=2, metavar=("OLD_VER", "NEW_VER"), help="Diff two Antigravity build versions.")
    parser.add_argument("--serve", action="store_true", help="Start local web dashboard server.")
    parser.add_argument("--port", type=int, default=8787, help="Port for local web dashboard (default: 8787).")
    args = parser.parse_args()

    gh_user = os.environ.get("GITHUB_USER", "statswire")
    if args.daemon:
        run_ci_daemon(
            github_user=gh_user,
            loop_minutes=float(os.environ.get("LOOP_MINUTES", "335")),
            fast_interval=float(os.environ.get("FAST_INTERVAL_SECONDS", "20")),
            full_interval=float(os.environ.get("FULL_INTERVAL_SECONDS", "180")),
        )
        return

    engine = TrackerEngine(github_user=gh_user)

    if args.diff:
        cards = engine.custom_antigravity_diff(args.diff[0], args.diff[1])
        print_cards_cli(cards)
        return

    if args.fast:
        feed = engine.run_all_scans(notify_discord=True, fast_only=True)
        print(f"\n[ModelPulse] Fast-lane scan complete! ({feed['stats']['new_in_this_scan']} new, {len(feed['cards'])} total cards)")
        return

    if args.scan:
        feed = engine.run_all_scans(notify_discord=True)
        print(f"\n[ModelPulse] Scan complete! Generated {len(feed['cards'])} diff cards.")
        print_cards_cli(feed["cards"][:6])
        return

    # Default or --serve: ensure feed exists, then launch server
    if not DOCS_FEED_FILE.exists():
        engine.run_all_scans(notify_discord=False)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), ModelPulseHandler)
    print(f"\n🚀 ModelPulse Live Dashboard running at: http://localhost:{args.port}")
    print("   Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
        server.server_close()


if __name__ == "__main__":
    main()
