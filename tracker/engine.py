"""Core orchestration engine for ModelPulse."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import gzip
import json
import os
import pathlib
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from tracker import novelty, pricing as pricing_mod, stories as story_mod
from tracker.extractor import is_legacy_model_id
from tracker.intelligence import DevinCliScanner, DevinDesktopScanner, LiteLlmRegistryScanner, ModelsDevApiScanner, ModelsDevGitScanner, IdentityLedger, classify_known, dedupe_intelligence_cards, intelligence_metrics, reconcile_identities
from tracker.extractor import is_legacy_model_id
from tracker.notifiers import build_intelligence_embed, build_story_embed, build_x_post_text, send_discord_webhook
from tracker.feeds import write_syndication_feeds
from tracker.discord_receipts import read_json as read_receipts, record_delivery
from tracker.scanners import (
    BASELINES_FILE,
    AntigravityAcpScanner,
    AntigravityCliScanner,
    AntigravityDesktopScanner,
    AntigravityIdeScanner,
    CliInsightsScanner,
    DocsAndGlobalRegistryScanner,
    HighAlphaLeakChannelsScanner,
    HuggingFaceOpenSourceScanner,
    KimiCodeAndRouterScanner,
    LmArenaScanner,
    NpmCliAndSdkScanner,
    OpenAiApiSpecScanner,
)

RETIRED_CARD_IDS: Set[str] = {
    "litellm-diff-25799099",
    "arena-stealth-codenames",
    "arena-scout-nano-banana-2.1",
    "docs-diff-cursor-docs-8c4ad9e1",
    "docs-diff-gcp-vertex-models-bd26de54",
    "docs-diff-gcp-vertex-versions-bd26de54",
    "npm-_xai-official_grok-linux-x64-0.1.220-1.0.69",
    "docs-diff-anthropic-platform-docs-d86bce0d",
    "docs-diff-azure-foundry-partners-c27df2eb",
    "docs-diff-cursor-docs-ad78a907",
    "docs-diff-gcp-vertex-models-d86bce0d",
    "docs-diff-gcp-vertex-versions-d86bce0d",
    "engine-pr-sgl-project_sglang-46514",
    "engine-pr-sgl-project_sglang-46546",
    "engine-pr-sgl-project_sglang-55763",
    "engine-pr-vllm-project_vllm-71965",
    "engine-pr-vllm-project_vllm-72837",
    "arena-ckpt-swap-700ebed5a4",
    "web-bundle-aistudio-models-e3d81658",
    "google-internal-registry-krypton",
    "devin-cli-3000.12.57-3000.13.4-openai",
    "vertex-quota-kimi-bc14cc95",
    "vertex-quota-google-f3afe98e",
    # 2026-11-18 aggregator route/metadata syncs of old/already-tracked models (models-dev & litellm-intelligence)
    "intel-4ad4c1bab7fc82e03cda",
    "intel-9b0456e9d15ddcef4f33",
    "intel-2abf13489e0d4dc5b8a0",
    "intel-5c86b7c6266cb99073c6",
    "intel-b66a84eb72f7d9114144",
    "intel-42e71477662b03c3a2c6",
    "intel-3b1d856353caa61f8c1b",
    "intel-e8c22353e4f12bdcf3f8",
    "intel-0136f55572d98ec8c80f",
    "intel-7d3c7d4fb0b519fd27f3",
    "intel-492c4ee8fead716b68a8",
    "intel-c49e080e57e806dda351",
    "intel-08ef2fb8857160d3aa17",
    "intel-5d7dadc4e4a322f9238b",
    "intel-936f63c371b01bbad0ec",
    "intel-5c35a9848ab9dc462ead",
    "intel-e2dd2e17da5ab9aad6a5",
    "intel-c385b548213e6fffdadb",
    "intel-94a923745e50bf51ac0f",
    "intel-98a6d84ef84f8589e25f",
    "intel-c9780de0b72d985c03de",
    "intel-ca63235db45fba36bdbe",
    "intel-d2eff29d7acd9ba4d412",
    "intel-656f6b5c6bf6d43f9a5e",
    "intel-97f11ce462d2563cabaa",
    "intel-3f03c1df8b9257b23e71",
    "intel-849bd7f7e59226f36a5b",
    "intel-0d1d9285fcbfe948f976",
    "intel-d4b606d0fcd66e0ba617",
    "intel-5f142ca4239f98b94ec2",
    "intel-02013aa1ae3a49eb0e61",
    "intel-60d19a02b16ad44b2e04",
    "intel-501ffad87dacc940d231",
    "intel-d311ad7a71b32744c74e",
    "intel-1e844aa9325284afb7fc",
    "intel-c2fca4a95ecbf3b0d310",
    "intel-7d7856c62664277f7d1b",
    "intel-f96d43e64ab5c8172ad8",
    "intel-fc3e938aa6d523bfa2d6",
    "intel-c5cadd9a21fb1f7337e5",
    "intel-00e8129a7febdb9f1e8a",
    "intel-277f473c4e61bf78e1eb",
    "intel-0e5a00c77c1a085f2ff1",
    "intel-b1d84fe743d6259d790d",
    "intel-38b25ff67104134add73",
    "intel-c86e1bc490734e56c617",
    "intel-2fefbb483f70e0b8c495",
    "intel-bce809cb3aeb49f08493",
    "intel-5a39a4599e811f902a4f",
    # 2026-11-18 GCP Cloud Billing non-model tier/context/grounding SKUs & legacy Gemini 3/3.1 SKUs
    "cloud-billing-vertex-3a71508b",
    "cloud-billing-vertex-cee49b6c",
    "cloud-billing-vertex-84604e27",
    "cloud-billing-vertex-867aa146",
    "cloud-billing-vertex-3accefe3",
    "cloud-billing-vertex-443c55ca",
    "cloud-billing-vertex-98d84ad8",
    # 2026-11-18 Devin CLI concatenated .rodata neighbor false positive
    "devin-cli-3000.13.4-3000.14.30821-openai",
    # Carried Antigravity ACP diff with truncated/legacy gemini-for & gemini-pro-agent strings
    "ag-acp-1.4.4-1.4.5-diff",
    # Archival GPT-5 / GPT-5.5 system card sitemap re-index false flag
    "pre-release-openai_sitemap_routes-b5f809a6",
    # Archival Sora 2 system card matched when sitemap regex broadened on 2026-12-08
    "pre-release-openai_sitemap_routes-73224772",
    # Duplicate Codex Alpha cumulative insights emitted with identical bullets across alpha cuts
    "cli-insights-codex-alpha-0.176.0-alpha.38-0.176.0-alpha.39",
    "cli-insights-codex-alpha-0.176.0-alpha.40-0.176.0-alpha.41",
    "cli-insights-codex-alpha-0.176.0-alpha.41-0.176.0-alpha.42",
    "cli-insights-codex-alpha-0.176.0-alpha.42-0.176.0-alpha.43",
    # 2026-12-04 vLLM config refactor PR referencing Oct 2025 moonshotai/Kimi-Linear-48B-A3B
    "engine-pr-vllm-project_vllm-71860",
    # 2026-12-09 Antigravity Insiders mock quota-summary fixture (gemini-google-teamfood-wtu), not a model
    "ag-2.39.0-1.0.20261209054036__Insiders_-gemini-google-teamfood",
    # 2026-12-10 Antigravity Insiders Workspace entitlement tier (ws-gemini-teams-*-tier), not a model
    "ag-2.39.0-1.0.20261210010714__Insiders_-gemini-teams",
    # 2026-12-10 Antigravity CLI 1.5.28 Go .rodata string-gluing artifact (gemini-plugin + its...), not a model
    "ag-cli-1.5.27-1.5.28-gemini-pluginits",
}

# Scanners that re-emit their complete card set on every successful run (previous cards are replaced, not retained)
AUTHORITATIVE_SCANNERS: Set[str] = {"antigravity", "antigravity-cli", "antigravity-acp"}
# Status/radar cards that are never "new events" and never notify
SNAPSHOT_SCANNERS: Set[str] = set()
# Cards whose detected_at is the source's own publish timestamp (not first-seen time)
REFRESH_TIMESTAMP_SCANNERS: Set[str] = {"antigravity", "antigravity-cli", "antigravity-acp"}
CARD_RETENTION = timedelta(days=14)
NOTIFY_MAX_AGE = timedelta(hours=48)
STORY_ALERT_VERSION = "alerts:evidence:v1"
_ENGINE_WRITE_LOCK = threading.RLock()
_RETRACTED_MODEL_IDS = {"gemini-cw-1", "gemini-cw-200", "gemini-4-caching-pricing-changes"}


def _story_alert_marks(story: Dict[str, Any]) -> Set[str]:
    story_id = story["id"]
    marks = {story_id}
    marks.update(
        f"{story_id}#evidence:{card_id}"
        for card_id in story.get("card_ids", [])
        if not str(card_id).startswith("ag-rpc-")
    )
    marks.update(f"{story_id}#model:{model['id']}" for model in story.get("models", []) if model.get("id"))
    if story.get("kind") == "release":
        marks.add(story_id + "#release")
    return marks


def _is_duplicate_insights_story(story: Dict[str, Any], previous_stories: List[Dict[str, Any]]) -> bool:
    """True when a CLI-insights story only re-reports model IDs already alerted
    for the same tool in a previous feed.

    CLI-insights scanners emit one story per version transition (every alpha
    bump), which otherwise alerts Discord every few hours with the same models.
    A transition carrying a genuinely new model ID still alerts.
    """
    if not (story.get("cli_insights") or story.get("is_cli_insights")):
        return False
    tool_key = str(story.get("insights_tool_slug") or story.get("insights_tool") or "").lower()
    if not tool_key:
        return False
    cur_ids = {str(m.get("id") or "") for m in (story.get("models") or []) if m.get("id")}
    if not cur_ids:
        return False
    prior_ids: Set[str] = set()
    prior_alerted = False
    for prev in previous_stories or []:
        if prev.get("id") == story.get("id"):
            continue
        if not (prev.get("cli_insights") or prev.get("is_cli_insights")):
            continue
        prev_tool = str(prev.get("insights_tool_slug") or prev.get("insights_tool") or "").lower()
        if prev_tool != tool_key:
            continue
        prior_ids.update(str(m.get("id") or "") for m in (prev.get("models") or []) if m.get("id"))
        if prev.get("discord_alerted_at"):
            prior_alerted = True
    return bool(prior_alerted and cur_ids <= prior_ids)


def _is_retired_card(card: Dict[str, Any]) -> bool:
    """Snapshot-style or hardcoded cards produced by older tracker versions."""
    cid = card.get("id", "")
    scanner = card.get("scanner", "")
    return (
        cid in RETIRED_CARD_IDS
        # Subdomain (CT), AI Studio Angular UI routes, noisy OpenRouter removals, and third-party GitHub PR-scrub/code-search removed
        or scanner in (
            "cert-transparency",
            "cert-transparency-snapshot",
            "openrouter-removal",
            "github-pr-scrub",
            "github-code-leak",
        )
        or cid.startswith("openrouter-removed-")
        or cid.startswith("gh-scrub-")
        or cid.startswith("gh-code-leak-")
        or (
            (scanner == "provider-openapi" or cid.startswith("openapi-spec-"))
            and card.get("provider_evidence_kind") != "official_model_document_link"
        )
        or card.get("category") == "subdomain-ct"
        or cid.startswith("web-bundle-aistudio-routes-")
        or scanner == "models-dev-kimi"
        or cid.startswith(("models-dev-recent-", "vllm-arch-registry-"))
        or (scanner == "huggingface" and card.get("header", "").startswith("HUGGING FACE HUB"))
        or (scanner == "kimi-code" and card.get("title") == "Kimi K3.1 & Kimi Code Rules")
        or (scanner == "openrouter" and card.get("subtitle", "").startswith("Verified newly registered"))
        # Arena top-85-window diffs from before the full-table baseline: re-entries of long-released models
        or (cid.startswith("lmarena-lb-diff-") and (card.get("detected_at") or "") < "2026-10-27T12:00")
        # Antigravity /usage quota bucket mock fixture (gemini-google-teamfood-wtu) & Workspace entitlement tier (gemini-teams)
        or cid.endswith("-gemini-google-teamfood")
        or cid.endswith("-gemini-teams")
        or cid.endswith("-gemini-pluginits")
        # Go .rodata string-gluing artifact on existing ClaimBankedQuotaReset RPC ("Temporary..." adjacent literal)
        or cid == "ag-rpc-claimbankedquotaresettemporary"
        # Withhold the whole card: its title, evidence or rendered image can still repeat the claim.
        or any(
            str(model.get("id") or "").strip().lower().rsplit("/", 1)[-1] in _RETRACTED_MODEL_IDS
            for model in card.get("models") or []
            if isinstance(model, dict)
        )
        # Official Microsoft org mirror of 4-month-old Ruicheng/moge-3-* weights (Aug 18, 2026, byte-for-byte identical)
        or cid in ("hf-microsoft_moge-3-vitg", "hf-microsoft_moge-3-vitl")
        # SGLang dev/GPU Docker tags for already-released GLM-5.3 / GLM-5.3-Flash
        or (
            scanner == "docker-hub"
            and bool(card.get("models"))
            and all(
                str(m.get("id") or "").lower() in ("glm53-fp8kv-rubin-c569263", "dev-glm53-flash-agentx", "dev-cu13-glm53-flash-agentx")
                for m in card.get("models", [])
            )
        )
    )


def _load_json(path: pathlib.Path, default: Any) -> Any:
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                return json.load(stream)
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json(path: pathlib.Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DOCS_DATA_DIR = ROOT_DIR / "docs" / "data"
FEED_FILE = DATA_DIR / "feed.json"
DOCS_FEED_FILE = DOCS_DATA_DIR / "feed.json"
SEEN_FILE = DATA_DIR / "seen_ids.json"
SCANNER_RUNS_FILE = ROOT_DIR / ".cache" / "scanner_runs.json"
# Baseline lists of model names that are already public (used as codename vocabulary, snapshotted BEFORE scanning
# so a codename that first shows up in this very scan is still flagged)
PUBLIC_NAME_BASELINES = (
    "litellm_keys", "models_dev", "arena_leaderboard_models", "arena_leaderboard_models_v2", "openrouter_models_v2",
    "vercel_gateway_models", "opencode_zen_models", "chutes_models",
)


def _public_names_snapshot() -> List[str]:
    base = _load_json(BASELINES_FILE, {})
    names: List[str] = []
    for key in PUBLIC_NAME_BASELINES:
        val = base.get(key)
        if isinstance(val, list):
            names.extend(str(v) for v in val)
    return names


class TrackerEngine:
    """Runs all model scanners, deduplicates cards, preserves first-seen timestamps, and triggers notifications."""

    def __init__(self, github_user: str = "statswire") -> None:
        self.github_user = github_user
        self.ag_scanner = AntigravityDesktopScanner()
        self.ag_ide_scanner = AntigravityIdeScanner()
        self.ag_cli_scanner = AntigravityCliScanner()
        self.ag_acp_scanner = AntigravityAcpScanner()
        self.cli_insights_scanner = CliInsightsScanner()
        self.npm_scanner = NpmCliAndSdkScanner()
        self.kimi_router_scanner = KimiCodeAndRouterScanner()
        self.docs_scanner = DocsAndGlobalRegistryScanner()
        self.arena_scanner = LmArenaScanner()
        self.hf_scanner = HuggingFaceOpenSourceScanner()
        self.high_alpha_scanner = HighAlphaLeakChannelsScanner()
        self.openai_spec_scanner = OpenAiApiSpecScanner()
        self.intelligence_scanners = [ModelsDevApiScanner(), LiteLlmRegistryScanner(), ModelsDevGitScanner(), DevinCliScanner(), DevinDesktopScanner()]
        self._merge_lock = threading.RLock()
        self._feed_cache_meta: Optional[Tuple[pathlib.Path, int, int]] = None
        self._feed_cache_data: Optional[Dict[str, Any]] = None

    def _load_feed_cached(self) -> Dict[str, Any]:
        """Read and parse FEED_FILE at most once per mtime/size change across warm scans."""
        target = FEED_FILE
        if not target.exists():
            return {}
        try:
            st = target.stat()
            sig = (target, st.st_mtime_ns, st.st_size)
            if self._feed_cache_meta == sig and isinstance(self._feed_cache_data, dict):
                return self._feed_cache_data
            parsed = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                self._feed_cache_meta = sig
                self._feed_cache_data = parsed
                return parsed
        except Exception:
            pass
        return {}

    def notify_intelligence(self, cards: List[Dict[str, Any]], enabled: bool = True, catalog: Any = None) -> None:
        if not enabled:
            return
        seen = self.load_seen_ids()
        pending = []
        for card in cards:
            marker = f"intel-alert-{card['id']}"
            evidence_path = ROOT_DIR / card.get("evidence_path", "")
            if (
                marker in seen
                or _is_retired_card(card)
                or card.get("skip_discord")
                or card.get("backfill")
                or card.get("candidate_only")
                or card.get("timestamp_invalid")
                or card.get("registry_update")
                or card.get("event_label") == "Registry update"
                or not card.get("evidence_retained")
            ):
                continue
            models = card.get("models") or []
            if models:
                det = novelty._parse_dt(card.get("detected_at") or card.get("first_seen") or "")
                cutoff = (det - novelty.RELEASE_GRACE).strftime("%Y-%m-%d")
                if all(
                    is_legacy_model_id(novelty._model_label(m))
                    or novelty.is_old_model(novelty._model_label(m), det, catalog)
                    or (
                        re.match(r"^\d{4}-\d{2}-\d{2}$", str(m.get("released_on") or "")[:10])
                        and str(m.get("released_on"))[:10] < cutoff
                    )
                    or m.get("registry_update")
                    for m in models
                ):
                    continue
            if not evidence_path.is_file():
                continue
            evidence = _load_json(evidence_path, {})
            if evidence.get("artifact_sha256") != card.get("artifact_sha256"):
                continue
            if card.get("first_seen", "") < (datetime.now(timezone.utc) - NOTIFY_MAX_AGE).isoformat():
                continue
            pending.append(card)
        # Per-family alert budget: at most 3 intelligence alerts per canonical
        # family per batch. Deferred cards stay unseen and retry next scan
        # (scanners re-emit state events), so a burst of sightings for one
        # model cannot flood Discord in a single cycle.
        family_counts: Dict[str, int] = {}
        delivered = 0
        for card in pending:
            if delivered >= 20:
                break
            fam_key = str(card.get("family") or card.get("title") or card.get("id") or "").lower()
            if fam_key and family_counts.get(fam_key, 0) >= 3:
                continue
            family_counts[fam_key] = family_counts.get(fam_key, 0) + 1
            delivered += 1
            marks = {f"intel-alert-{card['id']}"}
            if self._deliver_item(card, marks, build_intelligence_embed):
                seen.update(marks)
                self.save_seen_ids(seen)

    def _deliver_item(self, item, marks, builder) -> bool:
        mid = send_discord_webhook([item], github_user=self.github_user, embed_builder=builder).get(item["id"])
        if not mid:
            return False
        delivered_at = datetime.now(timezone.utc).isoformat()
        record_delivery(DATA_DIR / "discord_receipts.json", mid, item, marks, delivered_at)
        item["discord_alerted_at"] = delivered_at
        return True

    def load_seen_ids(self) -> Set[str]:
        # A previous scan may have stopped after saving its receipt but before
        # publishing the feed and updating the legacy seen set.
        seen = {mark for r in read_receipts(DATA_DIR / "discord_receipts.json", {}).values() for mark in r["marks"]}
        if SEEN_FILE.exists():
            try:
                seen.update(json.loads(SEEN_FILE.read_text(encoding="utf-8")))
            except Exception:
                pass
        return seen

    def save_seen_ids(self, seen: Set[str]) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        SEEN_FILE.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")

    def load_previous_timestamps(self) -> Dict[str, str]:
        """Load existing card timestamps from feed.json so repeat scans never reset a card's timestamp."""
        data = self._load_feed_cached()
        out: Dict[str, str] = {}
        for c in data.get("cards", []):
            cid = c.get("id")
            ts = c.get("detected_at")
            if cid and ts:
                out[cid] = ts
        return out

    def load_previous_cards(self) -> List[Dict[str, Any]]:
        return list(self._load_feed_cached().get("cards", []))

    def run_all_scans(self, notify_discord: bool = True, fast_only: bool = False) -> Dict[str, Any]:
        previous_feed_data = self._load_feed_cached()
        raw_prev_cards = previous_feed_data.get("cards", [])
        prev_timestamps = {c["id"]: c["detected_at"] for c in raw_prev_cards if c.get("id") and c.get("detected_at")}
        prev_cards = [
            c for c in raw_prev_cards
            if not _is_retired_card(c) and not (c.get("intelligence") and c.get("backfill"))
        ]
        previous_cards_by_id = {card["id"]: card for card in prev_cards}
        prev_codenames = {c["id"]: c["codenames"] for c in prev_cards if c.get("codenames")}
        scanner_runs = _load_json(SCANNER_RUNS_FILE, {})
        health_path = DATA_DIR / "intelligence/source_health.json"
        source_health = _load_json(health_path, {})
        public_names = _public_names_snapshot()
        now = datetime.now(timezone.utc)
        catalog = None
        early_intelligence_ids: Set[str] = set()
        early_delivery_times: Dict[str, str] = {}

        # (name, callable, min seconds between runs, scanner tags it owns)
        if fast_only:
            scanner_specs = [
                ("high-alpha-fast", self.high_alpha_scanner.scan_fast, 0, set()),
                ("openrouter-fast", self.kimi_router_scanner.scan_openrouter_only, 0, {"openrouter"}),
            ]
        else:
            scanner_specs = [
                ("npm", self.npm_scanner.scan, 0, {"npm"}),
                ("antigravity-acp", self.ag_acp_scanner.scan, 0, {"antigravity-acp"}),
                ("docs-registries", self.docs_scanner.scan, 0, {"docs-radar", "models-dev", "litellm"}),
                ("high-alpha", self.high_alpha_scanner.scan, 0, set()),
            ] + [
                (scanner.source, scanner.scan, scanner.poll_interval, {scanner.source}) for scanner in self.intelligence_scanners
            ] + [
                ("antigravity", lambda: self.ag_scanner.scan(max_stable=8), 0, {"antigravity"}),
                ("antigravity-ide", lambda: self.ag_ide_scanner.scan(max_stable=2), 900, {"antigravity-ide"}),
                ("antigravity-cli", lambda: self.ag_cli_scanner.scan(max_builds=3), 300, {"antigravity-cli", "antigravity-cli-insights"}),
                ("cli-insights", self.cli_insights_scanner.scan, 600, {"claude-code-insights", "codex-insights", "codex-alpha-insights", "gemini-cli-insights"}),
                ("kimi-vllm-openrouter", self.kimi_router_scanner.scan, 0, {"kimi-code", "vllm-registry", "openrouter"}),
                ("arena", self.arena_scanner.scan, 180, {"lmarena"}),
                ("huggingface", self.hf_scanner.scan, 0, {"huggingface"}),
                ("openai-spec", self.openai_spec_scanner.scan, 0, {"openai-spec"}),
            ]

        fresh_cards: List[Dict[str, Any]] = []
        ran_ok_tags: Set[str] = set()
        intelligence_status: Dict[str, Any] = {name: dict(status) for name, status in source_health.items() if any(scanner.source == name for scanner in self.intelligence_scanners)}
        intelligence_by_source = {scanner.source: scanner for scanner in self.intelligence_scanners}

        runnable_specs: List[Tuple[str, Callable[[], List[Dict[str, Any]]], int, Set[str]]] = []
        for name, fn, min_interval, tags in scanner_specs:
            health = source_health.setdefault(name, {})
            health["poll_interval_seconds"] = min_interval or (25 if fast_only else 120)
            last_success = health.get("last_success")
            health["stale"] = not last_success or (now - datetime.fromisoformat(last_success)).total_seconds() > max(600, (min_interval or 120) * 3)
            last = scanner_runs.get(name, "")
            if min_interval and last and (now - datetime.fromisoformat(last)).total_seconds() < min_interval:
                print(f"[ModelPulse] {name}: throttled (last run {last})")
                if name in intelligence_by_source:
                    intelligence_status[name] = dict(health)
                continue
            runnable_specs.append((name, fn, min_interval, tags))

        def _exec_scanner(spec: Tuple[str, Callable[[], List[Dict[str, Any]]], int, Set[str]]):
            s_name, s_fn, s_min, s_tags = spec
            attempt_iso = datetime.now(timezone.utc).isoformat()
            t0 = time.monotonic()
            try:
                out_cards = s_fn()
                done_iso = datetime.now(timezone.utc).isoformat()
                dur = time.monotonic() - t0
                if notify_discord and s_name in {"devin-cli", "devin-desktop"} and out_cards:
                    non_bf = [dict(c, models=[dict(m) for m in c.get("models", [])]) for c in out_cards if not c.get("backfill")]
                    if non_bf:
                        for c in non_bf:
                            prev_c = previous_cards_by_id.get(c["id"])
                            if prev_c is None:
                                c.setdefault("tracker_observed_at", done_iso)
                            else:
                                for fld in ("tracker_observed_at", "discord_alerted_at", "artifact_modified_at"):
                                    if prev_c.get(fld):
                                        c.setdefault(fld, prev_c[fld])
                        non_bf = classify_known(non_bf, public_names)
                        with _ENGINE_WRITE_LOCK:
                            nonlocal catalog
                            if catalog is None:
                                catalog = novelty.get_catalog(public_names)
                            early_c = novelty.apply(non_bf, catalog)
                            self.notify_intelligence(early_c, catalog=catalog)
                            early_intelligence_ids.update(c["id"] for c in early_c)
                            early_delivery_times.update({c["id"]: c["discord_alerted_at"] for c in early_c if c.get("discord_alerted_at")})
                return s_name, s_tags, attempt_iso, done_iso, dur, out_cards, None
            except Exception as exc:
                return s_name, s_tags, attempt_iso, datetime.now(timezone.utc).isoformat(), time.monotonic() - t0, [], exc

        # Keep devin-cli strictly sequenced ahead of devin-desktop so fast devin-cli alerts fire
        # before heavy 768MB desktop archive inspection begins, while all other scanners run in parallel.
        devin_specs = [sp for sp in runnable_specs if sp[0] in {"devin-cli", "devin-desktop"}]
        parallel_specs = [sp for sp in runnable_specs if sp[0] not in {"devin-cli", "devin-desktop"}]

        def _run_devin_chain() -> list:
            return [_exec_scanner(sp) for sp in devin_specs]

        results_by_name = {}
        if parallel_specs or devin_specs:
            total_units = len(parallel_specs) + (1 if devin_specs else 0)
            pool_sz = min(2 if fast_only else 8, max(1, total_units))
            if pool_sz <= 1:
                for sp in runnable_specs:
                    r = _exec_scanner(sp)
                    results_by_name[r[0]] = r
            else:
                with ThreadPoolExecutor(max_workers=pool_sz) as scan_pool:
                    futs = [scan_pool.submit(_exec_scanner, sp) for sp in parallel_specs]
                    devin_fut = scan_pool.submit(_run_devin_chain) if devin_specs else None
                    for fut in futs:
                        r = fut.result()
                        results_by_name[r[0]] = r
                    if devin_fut is not None:
                        for r in devin_fut.result():
                            results_by_name[r[0]] = r
        exec_results = [results_by_name[sp[0]] for sp in runnable_specs if sp[0] in results_by_name]

        with _ENGINE_WRITE_LOCK:
            # Refresh latest on-disk state in case a concurrent fast-lane tick committed while scanners were in flight
            latest_feed = self._load_feed_cached()
            if latest_feed:
                previous_feed_data = latest_feed
                raw_prev_cards = previous_feed_data.get("cards", [])
                prev_timestamps = {c["id"]: c["detected_at"] for c in raw_prev_cards if c.get("id") and c.get("detected_at")}
                prev_cards = [
                    c for c in raw_prev_cards
                    if not _is_retired_card(c) and not (c.get("intelligence") and c.get("backfill"))
                ]
                previous_cards_by_id = {card["id"]: card for card in prev_cards}
                prev_codenames = {c["id"]: c["codenames"] for c in prev_cards if c.get("codenames")}
            disk_runs = _load_json(SCANNER_RUNS_FILE, {})
            if isinstance(disk_runs, dict):
                scanner_runs.update(disk_runs)
            disk_health = _load_json(health_path, {})
            if isinstance(disk_health, dict):
                for hk, hv in disk_health.items():
                    if hk not in source_health:
                        source_health[hk] = hv
                    elif isinstance(hv, dict) and isinstance(source_health.get(hk), dict):
                        merged_subs = dict(hv.get("subsources") or {})
                        merged_subs.update(source_health[hk].get("subsources") or {})
                        source_health[hk] = {**hv, **source_health[hk]}
                        if merged_subs:
                            source_health[hk]["subsources"] = merged_subs

            for name, tags, attempt_iso, completed, dur_s, cards, exc in exec_results:
                health = source_health.setdefault(name, {})
                health["last_attempt"] = attempt_iso
                if exc is not None:
                    print(f"[ModelPulse] {name}: FAILED after {dur_s:.1f}s: {type(exc).__name__}: {str(exc)[:140]}")
                    health.update(status="failed", error_type=type(exc).__name__, error_detail=str(exc)[:140], consecutive_failures=health.get("consecutive_failures", 0) + 1, duration_seconds=round(dur_s, 3))
                    if name in intelligence_by_source:
                        intelligence_status[name] = dict(health)
                    continue
                for card in cards:
                    previous = previous_cards_by_id.get(card["id"])
                    if previous is None:
                        card.setdefault("tracker_observed_at", completed)
                    else:
                        for field in ("tracker_observed_at", "discord_alerted_at", "artifact_modified_at"):
                            if previous.get(field):
                                card.setdefault(field, previous[field])
                health.update(status="ok", last_success=completed, error_type=None, error_detail=None, consecutive_failures=0, stale=False, duration_seconds=round(dur_s, 3))
                if name in ("high-alpha", "high-alpha-fast"):
                    merged_sub = dict((source_health.get("high-alpha") or {}).get("subsources") or {})
                    merged_sub.update(self.high_alpha_scanner.source_health)
                    health["subsources"] = dict(self.high_alpha_scanner.source_health)
                    if "high-alpha" in source_health:
                        source_health["high-alpha"]["subsources"] = merged_sub
                print(f"[ModelPulse] {name}: {len(cards)} card(s) in {dur_s:.1f}s")
                if name in intelligence_by_source:
                    cards = [card for card in cards if not card.get("backfill")]
                    cards = classify_known(cards, public_names)
                    health.update(intelligence_by_source[name].status)
                    intelligence_status[name] = dict(health)
                    if name in {"devin-cli", "devin-desktop"}:
                        for c in cards:
                            if c["id"] in early_delivery_times:
                                c.setdefault("discord_alerted_at", early_delivery_times[c["id"]])
                elif name == "docs-registries":
                    cards = [card for card in cards if card.get("scanner") not in {"litellm", "models-dev"}]
                fresh_cards.extend(cards)
                ran_ok_tags |= tags
                scanner_runs[name] = now.isoformat()
            _save_json(SCANNER_RUNS_FILE, scanner_runs)
            _save_json(health_path, source_health)

            # Ultra-fast exit on quiet fast-lane polls: reuse in-memory feed & skip heavy catalog refreshes
            if fast_only and not fresh_cards and FEED_FILE.exists():
                existing = previous_feed_data or _load_json(FEED_FILE, None)
                if isinstance(existing, dict) and isinstance(existing.get("stats"), dict):
                    existing["scan_completed_at"] = datetime.now(timezone.utc).isoformat()
                    existing["stats"]["new_in_this_scan"] = 0
                    existing["stats"]["scan_mode"] = "fast"
                    existing["source_health"] = source_health
                    raw_fast = json.dumps(existing, indent=2, ensure_ascii=False)
                    FEED_FILE.write_text(raw_fast, encoding="utf-8", newline="\n")
                    DOCS_FEED_FILE.write_text(raw_fast, encoding="utf-8", newline="\n")
                    try:
                        st = FEED_FILE.stat()
                        self._feed_cache_meta = (FEED_FILE, st.st_mtime_ns, st.st_size)
                        self._feed_cache_data = existing
                    except Exception:
                        pass
                    return existing

            catalog = catalog or novelty.get_catalog(public_names)
            pricing_catalog = pricing_mod.get_pricing_catalog()

            # Carry previous cards forward: snapshot/authoritative scanners only when they did not run this time,
            # every other (event-diff) card for CARD_RETENTION so catches never vanish when a source hiccups.
            cutoff_iso = (now - CARD_RETENTION).isoformat()
            fresh_tags = {c.get("scanner", "") for c in fresh_cards}
            carried: List[Dict[str, Any]] = []
            for pc in prev_cards:
                tag = pc.get("scanner", "")
                if tag in AUTHORITATIVE_SCANNERS and not pc.get("cli_insights"):
                    if tag not in ran_ok_tags or tag not in fresh_tags:
                        carried.append(pc)
                elif (pc.get("detected_at") or "") >= cutoff_iso:
                    carried.append(pc)

            # Deduplicate by card ID and by (scanner, header, model_ids); fresh cards win over carried ones
            previous_stories = previous_feed_data.get("stories", [])
            prev_story_card_alerted: Dict[str, str] = {}
            for ps in previous_stories:
                if not isinstance(ps, dict) or ps.get("kind") == "registry":
                    continue
                ps_alerted = ps.get("discord_alerted_at")
                if not ps_alerted:
                    continue
                for cid in ps.get("card_ids", []):
                    if cid and cid not in prev_story_card_alerted:
                        prev_story_card_alerted[cid] = ps_alerted

            all_cards: List[Dict[str, Any]] = []
            seen_card_keys: Set[str] = set()
            for card in [*fresh_cards, *carried]:
                cid = card["id"]
                if cid in RETIRED_CARD_IDS or _is_retired_card(card):
                    continue
                if card.get("scanner") == "cloud-billing" and card.get("models"):
                    card["models"] = [
                        m for m in card["models"]
                        if not HighAlphaLeakChannelsScanner._BILLING_NON_MODEL_SUFFIX_RE.search(str(m.get("id", "")).lower())
                    ]
                    if not card["models"]:
                        continue
                    if not fast_only and not card.get("billing_pricing"):
                        try:
                            from tracker.scanners import humanize_model_id

                            m_id = str(card["models"][0].get("id") or "").strip().lower()
                            pretty = humanize_model_id(m_id)
                            if pretty:
                                exact_skus = self.high_alpha_scanner._fetch_keyless_public_skus([pretty])
                                bp = HighAlphaLeakChannelsScanner._summarize_billing_skus(exact_skus, m_id)
                                if bp.get("rows"):
                                    card["billing_pricing"] = bp
                        except Exception:
                            pass
                if card.get("scanner") == "ide-build-diff" and card.get("models"):
                    kept_ide: List[Dict[str, Any]] = []
                    removed_ide: List[str] = []
                    for m in card["models"]:
                        mid_str = str(m.get("id", ""))
                        stem_toks = re.sub(r"-(?:minimal|low|medium|high|xhigh|max)$", "", mid_str.lower()).split("-")
                        if (
                            re.search(r"\.[a-z]", mid_str, re.I)
                            or is_legacy_model_id(mid_str)
                            or "persiste" in mid_str.lower()
                            or (stem_toks and stem_toks[0] in HighAlphaLeakChannelsScanner._GENERIC_TIER_STEMS)
                        ):
                            removed_ide.append(mid_str)
                        else:
                            kept_ide.append(m)
                    card["models"] = kept_ide
                    if not card["models"]:
                        continue
                    if removed_ide:
                        first_ide = str(kept_ide[0].get("id", ""))
                        for r_id in removed_ide:
                            if r_id and r_id in card.get("title", ""):
                                card["title"] = card["title"].replace(r_id, first_ide)
                models_sig = ",".join(sorted(m.get("id", "") for m in card.get("models", [])))
                content_key = cid if card.get("cli_insights") else f"{card.get('scanner')}|{card.get('header')}|{models_sig}"
                if cid in seen_card_keys or content_key in seen_card_keys:
                    continue
                seen_card_keys.add(cid)
                seen_card_keys.add(content_key)

                if cid in prev_timestamps and card.get("scanner") not in REFRESH_TIMESTAMP_SCANNERS:
                    card["detected_at"] = prev_timestamps[cid]
                if cid in prev_codenames:
                    card["codenames"] = sorted(set(card.get("codenames") or []) | set(prev_codenames[cid]))
                if cid in early_delivery_times:
                    card["discord_alerted_at"] = early_delivery_times[cid]
                elif not card.get("discord_alerted_at") and cid in prev_story_card_alerted:
                    card["discord_alerted_at"] = prev_story_card_alerted[cid]

                all_cards.append(card)

            # Drop models that were already public when the card was detected; flag unknown codename tokens
            n_before = len(all_cards)
            all_cards = novelty.apply(all_cards, catalog)
            # Collapse cross-scanner/gateway duplicates of the same canonical model
            # (e.g. models-dev-api + models-dev-git listings of one release) into a
            # single card with merged sightings before alerting/publishing.
            all_cards = dedupe_intelligence_cards(all_cards)
            if len(all_cards) != n_before:
                print(f"[ModelPulse] novelty filter: {n_before} -> {len(all_cards)} card(s) after filters/dedupe")
            else:
                print(f"[ModelPulse] novelty filter: {n_before} -> {len(all_cards)} card(s)")
            self.notify_intelligence([c for c in all_cards if c.get("intelligence") and c["id"] not in early_intelligence_ids], notify_discord, catalog=catalog)

            # Attach live pricing from Official Docs, LiteLLM, models.dev & OpenRouter to every card and model
            ledger = IdentityLedger(DATA_DIR / "intelligence")
            ledger.enqueue(all_cards)
            reconciliation = _load_json(DATA_DIR / "intelligence/reconciliation.json", {})
            if not reconciliation.get("completed_at") or (now - datetime.fromisoformat(reconciliation["completed_at"])).total_seconds() >= 86400:
                try:
                    reconcile_identities(DATA_DIR / "intelligence")
                except Exception as exc:
                    print(f"[ModelPulse] Retained evidence reconciliation: {type(exc).__name__}")
            pricing_mod.enrich_cards_with_pricing(all_cards, pricing_catalog)

            for card in all_cards:
                card["x_post_text"] = build_x_post_text(card)

            all_cards.sort(key=lambda c: c.get("detected_at", ""), reverse=True)

            # One story per model across all sources; notify once per story (and once more when a leak ships)
            stories = story_mod.build_stories(all_cards, catalog, now=now, pricing_catalog=pricing_catalog)
            deliveries = {story["id"]: story["discord_alerted_at"] for story in previous_stories if story.get("discord_alerted_at")}
            for s in stories:
                if s["id"] in deliveries:
                    s["discord_alerted_at"] = deliveries[s["id"]]
                s["x_post_text"] = story_mod.story_x_text(s)

            seen_ids = self.load_seen_ids()
            first_run = not seen_ids
            story_migration = not any(i.startswith("story-") for i in seen_ids)
            if STORY_ALERT_VERSION not in seen_ids:
                for previous_story in previous_stories:
                    previous_id = previous_story["id"]
                    if previous_id in seen_ids:
                        seen_ids.update(_story_alert_marks(previous_story) - {previous_id, previous_id + "#release"})
                seen_ids.add(STORY_ALERT_VERSION)
            intel_ids_in_feed = {c["id"] for c in all_cards if c.get("intelligence")}
            skip_discord_ids_in_feed = {c["id"] for c in all_cards if c.get("skip_discord")}
            notify_cutoff = (now - NOTIFY_MAX_AGE).isoformat()
            notify_stories: List[Dict[str, Any]] = []
            story_seen_ids: Set[str] = set()
            for s in stories:
                marks = _story_alert_marks(s)
                story_seen_ids |= marks
                if marks <= seen_ids or s["backfill"] or s.get("candidate_only"):
                    continue
                if s.get("kind") == "registry" or s.get("event_label") == "Registry update" or s.get("skip_discord") or s.get("is_metadata_diff") or s.get("timestamp_invalid"):
                    continue
                if _is_duplicate_insights_story(s, previous_stories):
                    continue
                s_models = s.get("models") or []
                if s_models and not s.get("leaderboard_top20") and not s.get("cli_insights"):
                    s_det = novelty._parse_dt(s.get("detected_at") or "")
                    s_cutoff = (s_det - novelty.RELEASE_GRACE).strftime("%Y-%m-%d")
                    if all(
                        is_legacy_model_id(str(m.get("id") or ""))
                        or novelty.is_old_model(str(m.get("id") or ""), s_det, catalog)
                        or (
                            re.match(r"^\d{4}-\d{2}-\d{2}$", str(m.get("released_on") or "")[:10])
                            and str(m.get("released_on"))[:10] < s_cutoff
                        )
                        for m in s_models
                    ):
                        continue
                muted_cids = {
                    cid for cid in s.get("card_ids", [])
                    if cid in intel_ids_in_feed or cid in skip_discord_ids_in_feed or f"intel-alert-{cid}" in seen_ids
                }
                if muted_cids:
                    non_muted_cids = [cid for cid in s.get("card_ids", []) if cid not in muted_cids]
                    has_unseen_non_muted = any(f"{s['id']}#evidence:{cid}" not in seen_ids for cid in non_muted_cids)
                    is_new_release = s.get("kind") == "release" and f"{s['id']}#release" not in seen_ids
                    if not has_unseen_non_muted and not is_new_release:
                        continue
                if (s.get("updated_at") or "") >= notify_cutoff:
                    notify_stories.append(s)
            new_cards = [
                c for c in all_cards
                if c["id"] not in seen_ids and c.get("scanner") not in SNAPSHOT_SCANNERS and not c.get("backfill")
            ]

            unsent = notify_stories[20:]
            if notify_discord and notify_stories and not first_run and not story_migration:
                card_by_id = {c["id"]: c for c in all_cards}
                for story in notify_stories[:20]:
                    if self._deliver_item(story, _story_alert_marks(story), build_story_embed):
                        for cid in story.get("card_ids", []):
                            if cid in card_by_id:
                                card_by_id[cid].setdefault("discord_alerted_at", story["discord_alerted_at"])
                    elif os.environ.get("DISCORD_WEBHOOK_URL"):
                        unsent.append(story)

            # Stories whose Discord alert failed, or didn't fit in this batch, stay unseen so the next scan sends them
            retry_ids: Set[str] = set()
            if not first_run and not story_migration:
                for s in unsent:
                    retry_ids |= _story_alert_marks(s)
            seen_ids.update(c["id"] for c in all_cards)
            seen_ids.update(story_seen_ids - retry_ids)
            self.save_seen_ids(seen_ids)

            day_ago = (now - timedelta(hours=24)).isoformat()
            feed_payload: Dict[str, Any] = {
                "generated_at": now.isoformat(),
                "scan_completed_at": datetime.now(timezone.utc).isoformat(),
                "github_user": self.github_user,
                "stats": {
                    "stories": len(stories),
                    "leaks": sum(1 for s in stories if s["kind"] == "leak"),
                    "releases": sum(1 for s in stories if s["kind"] == "release"),
                    "stories_24h": sum(1 for s in stories if (s.get("updated_at") or "") >= day_ago),
                    "sources_ok": sum(1 for v in source_health.values() if isinstance(v, dict) and v.get("status") == "ok") if fast_only else len(ran_ok_tags),
                    "total_cards": len(all_cards),
                    "new_in_this_scan": len(new_cards),
                    "scan_mode": "fast" if fast_only else "full",
                },
                "stories": stories,
                "cards": all_cards,
                "intelligence_status": intelligence_status,
                "source_health": source_health,
                "identities": ledger.summarize(),
                "intelligence_metrics": intelligence_metrics(all_cards, source_health, DATA_DIR / "intelligence"),
            }

            DATA_DIR.mkdir(parents=True, exist_ok=True)
            DOCS_DATA_DIR.mkdir(parents=True, exist_ok=True)

            feed_json = json.dumps(feed_payload, indent=2, ensure_ascii=False)
            FEED_FILE.write_text(feed_json, encoding="utf-8", newline="\n")
            DOCS_FEED_FILE.write_text(feed_json, encoding="utf-8", newline="\n")
            try:
                st = FEED_FILE.stat()
                self._feed_cache_meta = (FEED_FILE, st.st_mtime_ns, st.st_size)
                self._feed_cache_data = feed_payload
            except Exception:
                pass
            try:
                write_syndication_feeds(feed_payload, DOCS_DATA_DIR.parent)
            except Exception as exc:
                print(f"[ModelPulse] Syndication feed generation warning: {exc}")

            return feed_payload

    def custom_antigravity_diff(self, old_ver: str, new_ver: str) -> List[Dict[str, Any]]:
        """Diff any two Antigravity builds on demand by version string."""
        builds = self.ag_scanner.list_available_builds(max_stable=12)
        by_ver = {b["version"]: b for b in builds}
        for b in builds:
            if b.get("raw_version"):
                by_ver[b["raw_version"]] = b

        if old_ver not in by_ver or new_ver not in by_ver:
            raise ValueError(f"Unknown build version. Available: {list(by_ver.keys())}")

        cards = self.ag_scanner.diff_two_builds(by_ver[old_ver], by_ver[new_ver])
        for c in cards:
            c["x_post_text"] = build_x_post_text(c)
        return cards
