"""Collapse per-source cards into one "story" per model (one launch = one entry, many confirmations)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from tracker.extractor import _is_glued_model_id, docker_tag_core, infer_family_title, infer_provider, readable_arch_id
from tracker.novelty import RELEASE_GRACE, ReleasedCatalog, extract_embedded_date, normalize, strip_variants
from tracker.pricing import PricingCatalog, get_pricing_catalog

# Public listings/announcements in the historical "release" feed bucket, not proof of callability.
RELEASE_SCANNERS: Set[str] = {"openrouter", "huggingface", "modelscope", "gateway-radar", "pricing-radar", "artificial-analysis", "newsroom-rss", "official-changelog", "cloud-catalog", "media-labs", "benchmark-radar"}
UNVERIFIED_SCANNERS: Set[str] = {"github-code-leak"}
OPEN_WEIGHT_SCANNERS: Set[str] = {"huggingface", "modelscope"}
BENCHMARK_SCANNERS: Set[str] = {"artificial-analysis", "lmarena", "design-arena", "benchmark-radar", "eval-leaderboards", "statswire-eval"}
EXCLUDED_SCANNERS: Set[str] = {"cert-transparency", "cert-transparency-snapshot"}
GENERIC_PROVIDERS: Set[str] = {"modelsdev", "openrouter", "opensource", "unknown", ""}
STORY_WINDOW = timedelta(days=21)

PROVIDER_NAMES: Dict[str, str] = {
    "google": "Google", "anthropic": "Anthropic", "openai": "OpenAI", "xai": "xAI", "meta": "Meta",
    "mistral": "Mistral", "deepseek": "DeepSeek", "qwen": "Qwen", "kimi": "Moonshot", "zai": "Z.ai",
    "minimax": "MiniMax", "nvidia": "NVIDIA", "microsoft": "Microsoft", "azure": "Azure", "amazon": "Amazon",
    "cohere": "Cohere", "perplexity": "Perplexity", "cursor": "Cursor", "thinkingmachines": "Thinking Machines",
}
LITELLM_PREFIX_PROVIDERS: Dict[str, Tuple[str, str]] = {
    "azure": ("azure", "Azure"),
    "azure_ai": ("azure", "Azure AI"),
    "openai": ("openai", "OpenAI"),
    "chatgpt": ("openai", "OpenAI"),
    "anthropic": ("anthropic", "Anthropic"),
    "gemini": ("google", "Google"),
    "vertex_ai": ("google", "Vertex AI"),
    "bedrock": ("amazon", "AWS Bedrock"),
    "bedrock_converse": ("amazon", "AWS Bedrock"),
    "bedrock_mantle": ("amazon", "AWS Bedrock"),
    "dashscope": ("qwen", "DashScope"),
    "xai": ("xai", "xAI"),
    "deepseek": ("deepseek", "DeepSeek"),
    "moonshot": ("kimi", "Moonshot"),
    "zai": ("zai", "Z.ai"),
    "minimax": ("minimax", "MiniMax"),
    "mistral": ("mistral", "Mistral"),
    "github_copilot": ("microsoft", "GitHub Copilot"),
    "vercel_ai_gateway": ("openrouter", "Vercel AI Gateway"),
    "openrouter": ("openrouter", "OpenRouter"),
}
ORG_NAMES: Dict[str, str] = {
    "liquidai": "Liquid AI", "inclusionai": "Ant Group", "ibm-granite": "IBM", "ai21labs": "AI21 Labs",
    "allenai": "Ai2", "internlm": "InternLM", "baidu": "Baidu", "tencent": "Tencent", "apple": "Apple",
    "bytedance-seed": "ByteDance Seed", "meituan-longcat": "Meituan LongCat", "wan-ai": "Alibaba Wan",
    "rednote-hilab": "RedNote", "xiaomimimo": "Xiaomi MiMo", "stepfun-ai": "StepFun", "openbmb": "OpenBMB",
    "black-forest-labs": "Black Forest Labs", "stabilityai": "Stability AI", "microsoft-ai": "Microsoft AI",
}
ARENA_ORGS: Dict[str, str] = {
    "google": "google", "openai": "openai", "anthropic": "anthropic", "xai": "xai", "meta": "meta",
    "microsoft-ai": "microsoft", "microsoft": "microsoft", "deepseek": "deepseek", "alibaba": "qwen",
    "moonshot": "kimi", "zhipu": "zai", "zai": "zai", "mistral": "mistral", "amazon": "amazon",
    "minimax": "minimax", "nvidia": "nvidia", "cohere": "cohere",
}

SCANNER_LABELS: Dict[str, str] = {
    "openrouter": "OpenRouter",
    "huggingface": "Hugging Face",
    "modelscope": "ModelScope Hub",
    "litellm": "LiteLLM registry",
    "models-dev": "models.dev",
    "npm": "npm SDK release",
    "antigravity": "Antigravity desktop build",
    "antigravity-ide": "Antigravity IDE build",
    "antigravity-cli": "Antigravity CLI build",
    "antigravity-cli-insights": "Antigravity CLI Insights",
    "claude-code-insights": "Claude Code Insights",
    "codex-insights": "OpenAI Codex CLI Insights",
    "codex-alpha-insights": "OpenAI Codex Alpha Insights",
    "gemini-cli-insights": "Gemini CLI Insights",
    "antigravity-acp": "Antigravity ACP config",
    "lmarena": "LMArena",
    "design-arena": "Design Arena",
    "artificial-analysis": "Artificial Analysis",
    "git-forensics": "SDK git history",
    "kimi-code": "Kimi Code",
    "vllm-registry": "vLLM registry",
    "openai-spec": "OpenAI API spec",
    "chatgpt-workspace": "ChatGPT workspace registry",
    "pricing-radar": "Official pricing page",
    "github-code-leak": "GitHub benchmark & config",
    "github-pr-scrub": "GitHub PR edit history",
    "provider-openapi": "Official model documentation",
    "vertex-ai-quotas": "Vertex AI Quotas registry",
    "cloud-billing": "Google Cloud Billing catalog",
    "live-api-diff": "Live Provider API",
    "gateway-radar": "Live API Gateway",
    "devin-cli": "Devin CLI binary",
    "devin-desktop": "Devin Desktop bundle",
    "litellm-intelligence": "LiteLLM commit-pinned registry",
    "docker-hub": "Docker Hub",
    "cloud-catalog": "Cloud Model Catalog",
    "media-labs": "Direct Media Lab",
    "benchmark-radar": "SWE-bench Leaderboard",
    "eval-leaderboards": "Live Eval Leaderboard",
    "statswire-eval": "StatsWire Canary Eval",
    "newsroom-rss": "Official Newsroom",
    "official-changelog": "Official Changelog",
    "openrouter-diff": "OpenRouter Spec Diff",
    "openrouter-removal": "OpenRouter Removal",
}
_WORD_FIX = {
    "Openai": "OpenAI", "Ai": "AI", "Sdk": "SDK", "Github": "GitHub", "Vllm": "vLLM", "Sglang": "SGLang",
    "Pr": "PR", "Api": "API", "Ct": "CT", "Npm": "npm", "Xai": "xAI", "Llm": "LLM", "Gcp": "GCP",
    "Aws": "AWS", "Deepseek": "DeepSeek", "Minimax": "MiniMax", "Z.ai": "Z.ai", "Day-0": "Day-0",
    "Ibm": "IBM", "Ai21": "AI21", "Internlm": "InternLM", "Minicpm": "MiniCPM", "Longcat": "LongCat",
    "Rednote": "RedNote", "Llama.cpp": "llama.cpp", "Cli": "CLI", "Ide": "IDE", "Eap": "EAP",
}
_SIZE = re.compile(r"^\d+(?:\.\d+)?[mbkt]$")
_PRECISION = {"fp", "bf", "int", "nvfp", "mxfp", "w"}
_DISPLAY_NOISE = re.compile(r"[-_\s](?:NVFP4|MXFP4|FP8|FP4|BF16|FP16|GGUF|AWQ|GPTQ|MLX|INT4|INT8|Diffusers)\b", re.I)
_DISPLAY_SIZE = re.compile(r"[-_\s](?:[AE]?\d+(?:\.\d+)?[MBK])\b", re.I)


_BARE_FAMILY_KEYS: Set[str] = {
    "gpt", "gemini", "claude", "grok", "llama", "mistral", "deepseek",
    "qwen", "kimi", "minimax", "glm", "nova", "imagen", "veo", "lyria", "genie", "gemma",
}
_HOST_ONLY_PROVIDERS: Set[str] = {"azure", "amazon", "openrouter", "modelsdev", "opensource", "unknown", ""}
_ROUTER_PREFIXES: Set[str] = {
    "concentrate", "cloudflare-ai-gateway", "vercel", "vercel-ai-gateway", "openrouter",
    "together", "togetherai", "deepinfra", "fireworks", "fireworks-ai", "groq", "chutes",
    "novita", "nebius", "cerebras", "siliconflow", "baseten", "parasail", "friendli",
    "hyperbolic", "featherless", "helicone", "github-models", "litellm", "modelsdev",
    "opencode", "zen", "inference", "synthetic", "wandb", "huggingface", "hf",
    "kilo", "nano-gpt", "ollama-cloud", "requesty", "portkey", "aihubmix", "302ai",
}


def story_key(raw: str) -> str:
    """'openai/gpt-6.1-terra-pro:batch' -> 'gpt-6-1-terra'; 'tencent/Hy-SimulMT-30B-A3B-FP8' -> 'hy-simulmt'."""
    norm_full = normalize(raw)
    toks = norm_full.split("-")
    if toks and toks[0] == "introducing":
        toks = toks[1:]
    out: List[str] = []
    i = 0
    while i < len(toks):
        t, nxt = toks[i], toks[i + 1] if i + 1 < len(toks) else ""
        if _SIZE.match(t):
            i += 1
            continue
        if t in ("a", "e") and _SIZE.match(nxt):  # MoE active-params / effective size: a3b, e4b
            i += 2
            continue
        if t in _PRECISION and nxt.isdigit():
            i += 2
            continue
        out.append(t)
        i += 1
    key = strip_variants("-".join(t for t in out if t))
    toks = key.split("-")
    while len(toks) > 1 and toks[-1] in ("pro", "batch", "interleave"):
        toks.pop()
        key = strip_variants("-".join(toks))
        toks = key.split("-")
    # Never collapse unrelated aliases (e.g. gpt-default, gpt-chat-latest) into a bare 1-word family key
    if key in _BARE_FAMILY_KEYS and norm_full and norm_full != key:
        return norm_full
    return key


def source_label(card: Dict[str, Any]) -> str:
    scanner = card.get("scanner", "")
    if scanner == "gateway-radar" and card.get("gateway_name"):
        return str(card["gateway_name"])
    if scanner in SCANNER_LABELS:
        return SCANNER_LABELS[scanner]
    if scanner == "engine-pr-leak":
        engine = str(card.get("header", "")).split()[0].capitalize()
        return f"{_WORD_FIX.get(engine, engine)} pull request"
    head = str(card.get("header", "")).split(" · ")[0]
    head = re.sub(r"\s+(?:DIFF|SCOUT|RADAR)$", "", head.strip(), flags=re.I)
    words = [_WORD_FIX.get(w.capitalize(), w.capitalize()) for w in head.split()]
    return " ".join(words) or scanner


def active_source(item: Dict[str, Any]) -> Dict[str, Any]:
    if item.get("active_source"):
        return item["active_source"]
    sources = item.get("sources") or []
    if sources:
        primary = [s for s in sources if s.get("scanner") not in {"models-dev-api", "models-dev-git", "litellm", "litellm-intelligence"}]
        return max(primary or sources, key=lambda s: s.get("detected_at") or "")
    return {"scanner": item.get("scanner"), "label": source_label(item) or item.get("first_source")}


def observation_headline(item: Dict[str, Any]) -> str:
    """Describe the observed surface in plain English, not an inferred launch by the model's creator.

    Headlines are verb-first so a reader knows *what happened* in one glance:
    "New model image tag on Docker Hub", "New model ID in npm SDK release",
    "Registry update in LiteLLM" — never a bare "ID in …".
    """
    src = active_source(item)
    scanner, label = src.get("scanner"), src.get("label") or "Source"
    # live-api-diff intentionally excluded: an authenticated /models listing is a
    # release-grade signal, so it falls through to "New {Provider} Model" instead
    # of the long, truncating "Listed on Live Provider API".
    if scanner in {"gateway-radar", "openrouter", "zai-gateway", "huggingface", "modelscope", "cloud-catalog", "design-arena", "lmarena"}:
        return f"Listed on {label}"
    if scanner == "docker-hub":
        return "New model image tag on Docker Hub"
    if scanner == "engine-pr-leak":
        return f"Model ID in {label}"
    if scanner in {"provider-openapi", "docs-radar", "openai-spec", "npm", "ide-build-diff", "antigravity", "antigravity-cli", "antigravity-ide", "git-forensics", "web-bundle-diff", "vllm-registry"}:
        return f"New model ID in {label}"
    if scanner in {"litellm", "litellm-intelligence", "models-dev", "models-dev-api", "models-dev-git"}:
        reg_label = {
            "litellm": "LiteLLM",
            "litellm-intelligence": "LiteLLM registry",
            "models-dev": "models.dev",
            "models-dev-api": "models.dev API",
            "models-dev-git": "models.dev registry",
        }.get(str(scanner), label)
        if item.get("event_label") == "Registry update" or str(item.get("kind") or "").lower() == "registry":
            return f"Registry update in {reg_label}"
        return f"New model listed in {reg_label}"
    return ""


def displayed_models(item: Dict[str, Any]) -> List[Dict[str, Any]]:
    return item.get("observed_models", item.get("models") or [])


def _model_label(m: Dict[str, Any]) -> str:
    mid = str(m.get("id", ""))
    return str(m.get("name", "")) if (not mid or mid.startswith("org:") or " · " in mid) else mid


def _clean_name(name: str) -> str:
    name = re.sub(r"^[^:]{1,40}:\s+", "", name.strip())  # "OpenAI: GPT-6.1 Terra"
    name = re.sub(r"\s*\([^)]*\)", "", name).strip()
    return name


def _parse(iso: str) -> datetime:
    try:
        dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def _humanize(key: str) -> str:
    out: List[str] = []
    for t in key.split("-"):
        if t.isdigit() and out and out[-1][-1:].isdigit():
            out[-1] += "." + t
        elif t.isdigit() and out and out[-1] in ("GPT", "GLM"):
            out[-1] += "-" + t
        elif t.isdigit() or len(t) <= 3 and not t.isalpha():
            out.append(t.upper())
        else:
            out.append("DeepSeek" if t == "deepseek" else (t.upper() if t in ("gpt", "glm", "vl", "oss") else t.capitalize()))
    return " ".join(out)


def _fmt_delta(seconds: float) -> str:
    mins = int(seconds // 60)
    if mins < 60:
        return f"{max(mins, 1)} min"
    hours = mins // 60
    if hours < 48:
        return f"{hours} h"
    return f"{hours // 24} days"


def _card_keys(card: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    if card.get("leaderboard_top20"):
        key = str(card.get("id") or "aa-top20")
        models = card.get("models") or [{"id": card.get("title", "Top 20"), "name": card.get("title", "Top 20")}]
        return [(key, model) for model in models]
    if card.get("cli_insights"):
        key = str(card.get("id") or "cli-insights")
        models = card.get("models") or [{"id": card.get("title", "CLI Insights"), "name": card.get("title", "CLI Insights")}]
        return [(key, model) for model in models]
    if card.get("intelligence") and card.get("family"):
        fam_key = story_key(card["family"]) or card["family"]
        return [(fam_key, model) for model in card.get("models", [])]
    key_prefix = ""
    if card.get("is_metadata_diff"):
        key_prefix = "diff-"
    elif card.get("is_removal") and card.get("scanner") == "openrouter-removal":
        key_prefix = "removed-"
    elif card.get("scanner") == "cloud-billing":
        key_prefix = "billing-"
    out: List[Tuple[str, Dict[str, Any]]] = []
    models = card.get("models") or []
    if card.get("scanner") == "engine-pr-leak":
        # Bare architecture IDs ("LiquidAI/lfm3") add nothing next to "LiquidAI/LFM3-1.7B"
        ids = [str(m.get("id", "")).lower() for m in models]
        models = [m for m in models if not any(o.startswith(str(m.get("id", "")).lower() + "-") for o in ids)]
    for m in models:
        k = story_key(_model_label(m))
        if k:
            out.append((key_prefix + k, m))
    if not out:
        k = story_key(str(card.get("title", ""))) or f"card-{card.get('id')}"
        out.append((key_prefix + k, {"id": card.get("title", ""), "name": card.get("title", "")}))
    return out


_KNOWN_CORRECTIONS: Dict[str, str] = {
    "story-battlemode": (
        "BattleMode was not new on 2026-12-12 — it has been in agy since "
        "1.5.23 or earlier (Dec 3). The endpoint is real; the timing was "
        "wrong. The tracker now requires absence from the previous 5 builds "
        "before alerting a new RPC."
    ),
}
_CODENAME_STOPLIST: Set[str] = {
    "unlabelled", "unlabeled", "vllm", "cloud", "internal", "service", "nonprod",
    "google", "anthropic", "openai", "promptopus", "bundle", "filetrans", "docling",
    "jetskiservice", "predictionservice",
}
_PROVIDER_SLUG_ALIASES: Dict[str, str] = {
    "bfl": "black-forest-labs",
    "black_forest_labs": "black-forest-labs",
}
_KIND_RANK: Dict[str, int] = {"release": 3, "leak": 2, "unverified": 1, "registry": 0}
_FAMILY_SUFFIX_WORDS: Set[str] = {
    "base", "small", "large", "medium", "mini", "xl", "xs", "lite", "plus",
    "flash", "thinker", "atd", "pro", "max", "ultra", "late", "early",
}


_CANON_PROVIDER_TOKENS: Set[str] = {
    "cohere", "openai", "anthropic", "google", "qwen", "mistral", "meta", "microsoft",
    "nvidia", "deepseek", "kimi", "moonshot", "zai", "zhipu", "minimax", "amazon",
    "xai", "perplexity", "cursor", "alibaba", "tencent", "baidu", "ibm",
}


def _canonical_model_key(mid: str) -> str:
    """Cross-spelling identity: 'cohere/transcribe-2' == 'cohere-transcribe-2.0'."""
    k = story_key(str(mid or ""))
    if not k:
        return str(mid or "").lower().strip()
    toks = k.split("-")
    while len(toks) > 2 and toks[-1] == "0" and toks[-2].isdigit():
        toks.pop()
    # story_key strips provider prefixes only for slash IDs; align hyphenated
    # spellings ('cohere-transcribe-2' -> 'transcribe-2') the same way.
    if len(toks) > 2 and toks[0] in _CANON_PROVIDER_TOKENS:
        toks = toks[1:]
    return "-".join(toks)


def _story_scanners(story: Dict[str, Any]) -> Set[str]:
    out = {str(s.get("scanner") or "").lower() for s in (story.get("sources") or []) if isinstance(s, dict)}
    out |= {str(s).lower() for s in (story.get("scanners") or [])}
    if story.get("scanner"):
        out.add(str(story["scanner"]).lower())
    out.discard("")
    return out


def _is_special_story(story: Dict[str, Any]) -> bool:
    return bool(
        story.get("leaderboard_top20")
        or story.get("cli_insights")
        or story.get("is_billing")
        or story.get("is_cli_insights")
    )


def _clean_codenames(codenames: List[Any], bullets: List[str], story: Dict[str, Any]) -> List[str]:
    route_segs: Set[str] = set()
    squashed: List[str] = []
    last_segs: Set[str] = set()
    for b in bullets:
        low = str(b).lower()
        last_segs.add(low.rsplit("/", 1)[-1])
        if low.startswith("/"):
            route_segs.update(t for t in re.split(r"[./]", low) if t)
        squashed.append(re.sub(r"[^a-z0-9]", "", low))
    out: List[str] = []
    seen: Set[str] = set()
    for cn in codenames or []:
        t = str(cn or "").strip().lower()
        if not t or t in seen or t in _CODENAME_STOPLIST:
            continue
        if t in route_segs or t in last_segs:
            continue
        if re.fullmatch(r"[0-9a-f]{5,}", t) and any(c.isdigit() for c in t):
            continue
        if "docker-hub" in _story_scanners(story) and re.fullmatch(r"[0-9a-f]{4,}", t):
            continue
        if any(sq.startswith(t) and len(sq) > len(t) for sq in squashed):
            continue
        seen.add(t)
        out.append(t)
    return out


def _title_needs_recompute(title: str, bullets: List[str], is_docker: bool) -> bool:
    if is_docker or not title:
        return True
    if re.search(r"\b\d{1,2} \d{1,2} \d{4}\s*$", title):
        return True
    for b in bullets:
        for seg in re.split(r"[-_/]", str(b)):
            if (
                len(seg) >= 6
                and sum(c.isdigit() for c in seg) >= 2
                and sum(c.isalpha() for c in seg) >= 2
                and seg.lower() in title.lower().replace("-", " ").replace("_", " ")
            ):
                return True
    return False


def _sanitize_story(story: Dict[str, Any]) -> None:
    slug = str(story.get("provider_slug") or "").lower().strip().lstrip("~")
    slug = _PROVIDER_SLUG_ALIASES.get(slug, slug)
    if slug:
        story["provider_slug"] = slug
    if slug == "thinkingmachines":
        story["provider_name"] = "Thinking Machines"
    if str(story.get("stage_word") or "") == "EARLY SIGNAL":
        story["stage_word"] = "UNVERIFIED"
    known_correction = _KNOWN_CORRECTIONS.get(str(story.get("id") or ""))
    if known_correction:
        story["correction"] = known_correction
    if _is_special_story(story):
        return
    scanners = _story_scanners(story)
    is_rpc = bool(
        story.get("is_feature_rpc")
        or str(story.get("category") or "").lower() == "feature-rpc-diff"
        or "FEATURE RPC" in str(story.get("header") or "").upper()
    )
    is_docker = "docker-hub" in scanners
    is_vllm_reg = "vllm-registry" in scanners
    for field in ("observed_models", "models"):
        lst = story.get(field)
        if not isinstance(lst, list):
            continue
        out: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for m in lst:
            if not isinstance(m, dict):
                continue
            mid = str(m.get("id") or m.get("name") or "").strip()
            if not mid:
                continue
            if mid.endswith(".") and len(mid) > 1 and mid[-2].isalnum():
                mid = mid[:-1]
            if _is_glued_model_id(mid):
                continue
            if is_vllm_reg and re.fullmatch(r"[A-Z][A-Za-z0-9]*", mid):
                mid = readable_arch_id(mid)
                m = {**m, "id": mid, "name": mid}
            if is_docker:
                core = docker_tag_core(mid)
                if not core:
                    continue
                mid = core
                m = {**m, "id": core, "name": core}
            ck = _canonical_model_key(mid)
            if ck in seen:
                continue
            seen.add(ck)
            out.append({**m, "id": str(m.get("id") or mid).strip()} if not is_docker and not is_vllm_reg else m)
        if is_rpc:
            methods = {
                str(m.get("id") or "").rsplit("/", 1)[-1]
                for m in out
                if not str(m.get("id") or "").startswith("/")
            }
            out = [
                m for m in out
                if not (str(m.get("id") or "").startswith("/") and str(m.get("id") or "").rsplit("/", 1)[-1] in methods)
            ]
        story[field] = out
    bullets = [str(m.get("id") or m.get("name") or "") for m in displayed_models(story)]
    story["codenames"] = _clean_codenames(list(story.get("codenames") or []), bullets, story)
    if bullets and _title_needs_recompute(str(story.get("title") or ""), bullets, is_docker):
        story["title"] = infer_family_title(bullets)
    try:
        from tracker.card_renderer import resolve_card_headline

        story["card_headline"] = resolve_card_headline(story)
    except Exception:
        pass


def _merge_story_group(group: List[Dict[str, Any]]) -> Dict[str, Any]:
    base = max(
        group,
        key=lambda s: (
            _KIND_RANK.get(str(s.get("kind") or ""), 0),
            len(s.get("sources") or []),
            str(s.get("updated_at") or s.get("detected_at") or ""),
        ),
    )
    for other in group:
        if other is base:
            continue
        have_src = {
            (x.get("scanner"), x.get("url"), x.get("detected_at"))
            for x in (base.get("sources") or [])
            if isinstance(x, dict)
        }
        for src in other.get("sources") or []:
            if not isinstance(src, dict):
                continue
            k = (src.get("scanner"), src.get("url"), src.get("detected_at"))
            if k not in have_src:
                base.setdefault("sources", []).append(src)
                have_src.add(k)
        for field in ("models", "observed_models"):
            if field == "observed_models" and "observed_models" in base:
                continue
            if not isinstance(other.get(field), list):
                continue
            have = {
                _canonical_model_key(str(m.get("id") or m.get("name") or ""))
                for m in (base.get(field) or [])
                if isinstance(m, dict)
            }
            for m in other[field]:
                if not isinstance(m, dict):
                    continue
                ck = _canonical_model_key(str(m.get("id") or m.get("name") or ""))
                if ck not in have:
                    base.setdefault(field, []).append(m)
                    have.add(ck)
        for field in ("card_ids",):
            if isinstance(other.get(field), list):
                have_ids = set(base.get(field) or [])
                for cid in other[field]:
                    if cid not in have_ids:
                        base.setdefault(field, []).append(cid)
                        have_ids.add(cid)
        base["codenames"] = sorted(set(base.get("codenames") or []) | set(other.get("codenames") or []))
        if (other.get("detected_at") or "9999") < (base.get("detected_at") or "9999"):
            base["detected_at"] = other.get("detected_at", "")
        if (other.get("updated_at") or "") > (base.get("updated_at") or ""):
            base["updated_at"] = other.get("updated_at", "")
        if _KIND_RANK.get(str(other.get("kind") or ""), 0) > _KIND_RANK.get(str(base.get("kind") or ""), 0):
            base["kind"] = other.get("kind")
    srcs = [s for s in (base.get("sources") or []) if isinstance(s, dict) and s.get("detected_at")]
    if srcs:
        latest = max(srcs, key=lambda s: s.get("detected_at") or "")
        base["active_source"] = {
            "scanner": latest.get("scanner", ""),
            "label": latest.get("label", ""),
            "url": latest.get("url", ""),
            "detected_at": latest.get("detected_at", ""),
        }
    base["source_count"] = len(base.get("sources") or [])
    base["scanners"] = sorted(_story_scanners(base))
    bullets = [str(m.get("id") or m.get("name") or "") for m in displayed_models(base)]
    base["codenames"] = _clean_codenames(list(base.get("codenames") or []), bullets, base)
    if not _is_special_story(base):
        stage_map = {
            "leak": "LEAK",
            "release": "HUB LISTING" if base.get("open_weights") else "LISTING",
            "registry": "REGISTRY UPDATE",
            "unverified": "UNVERIFIED",
        }
        stage = stage_map.get(str(base.get("kind") or ""), "LEAK")
        base["header"] = f"{stage} · {str(base.get('provider_name') or '').upper()}".strip(" ·")
        try:
            from tracker.card_renderer import resolve_card_headline

            base["card_headline"] = resolve_card_headline(base)
        except Exception:
            pass
    return base


def _sanitize_stories(stories: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Post-build hygiene: drop garbage bullets, clean codenames/titles/headlines,
    merge cross-spelling duplicates, collapse same-minute family batches,
    and dedupe identical leaderboard snapshots."""
    for s in stories:
        _sanitize_story(s)
    mergeable = [s for s in stories if not _is_special_story(s) and not s.get("is_feature_rpc")]
    specials = [s for s in stories if s not in mergeable]

    def _ts(s: Dict[str, Any]) -> datetime:
        return _parse(s.get("detected_at") or s.get("updated_at") or "")

    # 1) Exact canonical-model merges across sources/spellings within 7 days.
    parent: Dict[int, int] = {id(s): id(s) for s in mergeable}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    by_key: Dict[str, List[Dict[str, Any]]] = {}
    for s in mergeable:
        for m in displayed_models(s):
            ck = _canonical_model_key(str(m.get("id") or m.get("name") or ""))
            if ck:
                by_key.setdefault(ck, []).append(s)
    for group in by_key.values():
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                if abs((_ts(group[i]) - _ts(group[j])).total_seconds()) <= 7 * 86400:
                    union(id(group[i]), id(group[j]))
    merged: Dict[int, List[Dict[str, Any]]] = {}
    for s in mergeable:
        merged.setdefault(find(id(s)), []).append(s)
    out: List[Dict[str, Any]] = list(specials)
    for group in merged.values():
        out.append(group[0] if len(group) == 1 else _merge_story_group(group))

    # 2) Same-scanner, same-minute family batches (specter3 sizes, realtime variants).
    def _family_stem(ck: str) -> str:
        toks = ck.split("-")
        while len(toks) > 1 and toks[-1] in _FAMILY_SUFFIX_WORDS:
            toks.pop()
        return "-".join(toks)

    batch: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    rest: List[Dict[str, Any]] = []
    for s in out:
        if _is_special_story(s):
            rest.append(s)
            continue
        scanners = _story_scanners(s)
        scanner = str(active_source(s).get("scanner") or "").lower() or (sorted(scanners)[0] if scanners else "")
        minute = str(s.get("detected_at") or "")[:16]
        stem = ""
        for m in displayed_models(s):
            stem = _family_stem(_canonical_model_key(str(m.get("id") or m.get("name") or "")))
            if stem:
                break
        if scanner and minute and stem:
            batch.setdefault((scanner, minute, stem), []).append(s)
        else:
            rest.append(s)
    for group in batch.values():
        rest.append(group[0] if len(group) == 1 else _merge_story_group(group))

    # 3) Insights stories are preserved per version in the feed archive;
    # display throttling (one per tool/day in the All view) lives in the
    # site JS, and Discord dedupe lives in engine._is_duplicate_insights_story.
    deduped = rest

    # 4) Leaderboards: drop identical-snapshot repeats (same title + same top-3).
    seen_lb: Set[Tuple[str, Tuple[Any, ...]]] = set()
    final: List[Dict[str, Any]] = []
    for s in sorted(deduped, key=lambda x: str(x.get("updated_at") or x.get("detected_at") or ""), reverse=True):
        rows = s.get("leaderboard_top20") or []
        if rows:
            title_slug = re.sub(r"[^a-z0-9]+", " ", str(s.get("leaderboard_title") or s.get("title") or "").lower()).strip()
            sig = tuple((str(r.get("name") or r.get("slug") or ""), r.get("score")) for r in rows[:3])
            k = (title_slug, sig)
            if k in seen_lb:
                continue
            seen_lb.add(k)
        if not _is_special_story(s) and not displayed_models(s):
            continue
        final.append(s)
    return final


def build_stories(
    cards: Iterable[Dict[str, Any]],
    catalog: Optional[ReleasedCatalog] = None,
    now: Optional[datetime] = None,
    pricing_catalog: Optional[PricingCatalog] = None,
) -> List[Dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    pricing_catalog = pricing_catalog or get_pricing_catalog()
    usable = [
        c for c in cards
        if c.get("scanner") not in EXCLUDED_SCANNERS
        and c.get("category") != "subdomain-ct"
        and not str(c.get("id", "")).startswith("web-bundle-aistudio-routes-")
    ]
    non_litellm_keyed = [(c, _card_keys(c)) for c in usable if c.get("scanner") != "litellm"]
    non_litellm_all_keys = {k for _, kms in non_litellm_keyed for k, _ in kms}
    litellm_shared_primaries = {
        kms[0][0]
        for c in usable
        if c.get("scanner") == "litellm"
        for kms in (_card_keys(c),)
        if kms and kms[0][0] in non_litellm_all_keys and not kms[0][1].get("registry_update")
    }
    primaries = {kms[0][0] for _, kms in non_litellm_keyed if kms} | litellm_shared_primaries

    def resolve(k: str) -> Optional[str]:
        if k in primaries:
            return k
        best = None
        for p in primaries:
            if k.startswith(p + "-") and "-" in p and (best is None or len(p) > len(best)):
                best = p
        return best

    groups: Dict[str, Dict[str, Any]] = {}
    for card, kms in non_litellm_keyed:
        primary = kms[0][0]
        per_story: Dict[str, List[Dict[str, Any]]] = {}
        for k, m in kms:
            target = resolve(k) or primary
            per_story.setdefault(target, []).append(m)
        for target, models in per_story.items():
            g = groups.setdefault(target, {"cards": [], "models": []})
            g["cards"].append(card)
            g["models"].extend(models)

    # Process LiteLLM cards: merge entries that confirm an existing story from another source,
    # and group standalone LiteLLM additions by (card, provider_prefix) as "REGISTRY UPDATE" alerts.
    for card in (c for c in usable if c.get("scanner") == "litellm"):
        kms = _card_keys(card)
        per_story: Dict[str, List[Dict[str, Any]]] = {}
        for k, m in kms:
            matched = resolve(k) if not m.get("registry_update") else None
            if matched:
                per_story.setdefault(matched, []).append(m)
            else:
                raw_id = _model_label(m)
                prefix = raw_id.split("/")[0].lower() if "/" in raw_id else "openai"
                short_cid = str(card.get("id", "litellm")).rsplit("-", 1)[-1]
                reg_key = f"litellm-registry-{prefix}-{short_cid}"
                per_story.setdefault(reg_key, []).append(m)
        for target, models in per_story.items():
            g = groups.setdefault(target, {"cards": [], "models": []})
            g["cards"].append(card)
            g["models"].extend(models)

    stories: List[Dict[str, Any]] = []
    for key, g in groups.items():
        story = _make_story(key, g["cards"], g["models"], catalog, pricing_catalog=pricing_catalog)
        if _parse(story["updated_at"]) >= now - STORY_WINDOW:
            stories.append(story)
    stories = _sanitize_stories(stories)
    stories.sort(key=lambda s: (s.get("updated_at") or s.get("detected_at", ""), s.get("detected_at", "")), reverse=True)
    return stories


def _make_story(
    key: str,
    cards: List[Dict[str, Any]],
    models: List[Dict[str, Any]],
    catalog: Optional[ReleasedCatalog],
    pricing_catalog: Optional[PricingCatalog] = None,
) -> Dict[str, Any]:
    cards = sorted(cards, key=lambda c: c.get("detected_at") or "")
    first = cards[0]
    scanners = {c.get("scanner", "") for c in cards}
    is_litellm_registry_group = key.startswith("litellm-registry-")
    intelligence_only = all(card.get("intelligence") for card in cards)

    # Provider: most specific lab seen across sources
    lab = next((c for c in cards if c.get("provider_slug") not in GENERIC_PROVIDERS), first)
    provider_name = PROVIDER_NAMES.get(lab.get("provider_slug", ""), "")
    provider_slug = lab.get("provider_slug", "")
    # Arena's model config names the lab: {"id": "org:microsoft-ai · microsoftFalcon"} or {"org": "google"}
    arena_org = next(
        (
            (str(m.get("org") or "") or (str(m["id"])[4:].split(" · ")[0] if str(m.get("id", "")).startswith("org:") else "")).lower()
            for c in cards
            for m in c.get("models") or []
            if m.get("org") or str(m.get("id", "")).startswith("org:")
        ),
        "",
    )
    if not provider_name and arena_org and arena_org not in ("unknown", "none", "null"):
        slug = ARENA_ORGS.get(arena_org, "")
        provider_slug = slug or provider_slug
        provider_name = (ORG_NAMES.get(arena_org) or PROVIDER_NAMES.get(slug)
                         or " ".join(_WORD_FIX.get(w.capitalize(), w.capitalize()) for w in arena_org.split("-")))
    if not provider_name and " · " in str(lab.get("header", "")):
        org = str(lab["header"]).split(" · ")[-1]
        if org.upper() not in ("LIVE MODELS", "MULTI-PROVIDER", "NEXT.JS RSC STREAM", "LIVE DIFF") and not org.startswith("v"):
            provider_name = " ".join(_WORD_FIX.get(w.capitalize(), w.capitalize()) for w in org.split())
    if not provider_name:
        org_ids = [str(m.get("id", "")).split("/")[0].lower() for m in models if "/" in str(m.get("id", ""))]
        creator_map = {
            "mistralai": "mistral", "moonshotai": "kimi", "deepseek-ai": "deepseek", "meta-llama": "meta",
            "zai-org": "zai", "minimaxai": "minimax", "minimax-cn": "minimax", "qwen": "qwen",
            "alibaba": "qwen", "alibaba-cn": "qwen", "google": "google", "openai": "openai",
            "nvidia": "nvidia", "microsoft": "microsoft", "xai-org": "xai", "coherelabs": "cohere",
            "perplexity-ai": "perplexity",
        }
        non_router_orgs = [o for o in org_ids if o and o not in _ROUTER_PREFIXES]
        org = non_router_orgs[0] if non_router_orgs else ""
        if org in LITELLM_PREFIX_PROVIDERS:
            provider_slug, provider_name = LITELLM_PREFIX_PROVIDERS[org]
        else:
            slug = creator_map.get(org, "")
            if slug:
                provider_slug, provider_name = slug, PROVIDER_NAMES.get(slug, org)
            elif org:
                provider_name = ORG_NAMES.get(org, org.capitalize() if org.islower() else org)
        if not provider_name and models:
            m0 = str(models[0].get("id") or "").lower()
            m_dot = re.match(r"^(?:us-gov|us|eu|global|apac|jp|au)\.([a-z0-9-]+)\.", m0)
            if m_dot:
                v_slug = {"xai": "xai", "anthropic": "anthropic", "meta": "meta", "mistral": "mistral", "deepseek": "deepseek", "qwen": "qwen", "amazon": "amazon", "cohere": "cohere"}.get(m_dot.group(1), "amazon")
                provider_slug, provider_name = v_slug, PROVIDER_NAMES.get(v_slug, "AWS Bedrock")

    if intelligence_only:
        explicit_providers = {card.get("provider_slug", "unknown") for card in cards} - {"unknown", ""}
        provider_slug = next(iter(explicit_providers)) if len(explicit_providers) == 1 else "unknown"
        provider_name = next((card["provider_name"] for card in cards if card.get("provider_slug") == provider_slug), "Unattributed") if provider_slug != "unknown" else "Unattributed"

    is_billing_story = bool(cards) and all(c.get("scanner") == "cloud-billing" for c in cards)
    title_key = key[len("billing-"):] if (is_billing_story and key.startswith("billing-")) else key

    # Display name: the most-used clean catalog name that maps back to this story
    names: Counter = Counter()
    for c in cards:
        bonus = 2 if c.get("scanner") in ("openrouter", "models-dev", "gateway-radar", "huggingface", "modelscope") else 1
        for m in c.get("models") or []:
            label = _model_label(m)
            if c.get("scanner") in OPEN_WEIGHT_SCANNERS and "/" in label:
                n = label.rsplit("/", 1)[-1].replace("-", " ").replace("_", " ")
            else:
                n = _clean_name(str(m.get("name") or ""))
            if n and title_key in (story_key(n), story_key(label)):
                names[n] += bonus
    pretty = [n for n in names if " " in n or any(ch.isupper() for ch in n)]
    if pretty:
        title = sorted(pretty, key=lambda n: (-names[n], len(n)))[0]
    else:
        title = _humanize(title_key)
    model_ids_lower = {str(m.get("id", "")).lower() for m in models}
    if key == "cactus" and any(mid.startswith("kraken-") for mid in model_ids_lower):
        title = "Cactus & Kraken"
    elif key == "claude-donut-eap" and any(mid.startswith("silicon-") for mid in model_ids_lower):
        title = "Claude Donut EAP & Silicon"
    elif key == "hyperion":
        title = "Hyperion"

    # A routine registry refresh must not replace the evidence behind the displayed update.
    non_reg_cards = [c for c in cards if not c.get("registry_update") and c.get("scanner") != "litellm-intelligence"]
    explicit_pricing_scanners = {"openrouter", "gateway-radar"}
    explicit_model_prices: Dict[str, str] = {}
    card_explicit_prices: List[str] = []
    for c in cards:
        if c.get("scanner") not in explicit_pricing_scanners:
            continue
        cp = str(c.get("pricing") or "").strip()
        if cp and cp not in card_explicit_prices:
            card_explicit_prices.append(cp)
        for cm in c.get("models") or []:
            mp = str(cm.get("pricing") or "").strip()
            if mp:
                cm_lbl = _model_label(cm)
                if cm_lbl:
                    explicit_model_prices.setdefault(cm_lbl, mp)
                if mp not in card_explicit_prices:
                    card_explicit_prices.append(mp)

    variants: List[Dict[str, str]] = []
    by_norm: Dict[str, Dict[str, str]] = {}
    story_prices: List[str] = []
    model_release_dates: List[str] = []
    for m in models:
        label = _model_label(m)
        vid = re.sub(r"^(?:[\w.-]+/)+", "", label)
        vid = re.sub(r"^(?:global|us|eu|apac|jp|au)\.(?:[a-z]+\.)?", "", vid)
        vid = re.sub(r"\s*\((?:in|out):[^)]*\)$", "", vid).strip()
        vk = vid.lower() if is_litellm_registry_group else re.sub(r"^introducing-", "", normalize(vid))
        if not vid:
            continue
        price = explicit_model_prices.get(label, "")
        if price and price not in story_prices:
            story_prices.append(price)
        rel_hit = catalog.released_on(label) if catalog is not None else None
        emb_dt = extract_embedded_date(label) or extract_embedded_date(vid)
        m_rel = str(m.get("released_on") or (rel_hit[0] if rel_hit else "") or emb_dt or "").strip()
        if m_rel and m_rel not in model_release_dates:
            model_release_dates.append(m_rel)
        if vk not in by_norm:
            raw_name = str(m.get("name") or "")
            if raw_name.startswith("Referenced in "):
                raw_name = vid
            clean_n = _clean_name(raw_name or vid) or vid
            # Strip trailing pricing suffix from clean_n if pricing_radar put it in name
            clean_n = re.sub(r"\s+—\s+\$[0-9].*$", "", clean_n).strip()
            entry: Dict[str, str] = {"id": vid, "name": clean_n}
            if price:
                entry["pricing"] = price
            if m_rel:
                entry["released_on"] = m_rel
            for extra_k in ("host_slot", "uuid", "minted_at", "prev_uuid", "prev_minted_at", "org", "arena_provider"):
                if m.get(extra_k):
                    entry[extra_k] = str(m[extra_k])
            by_norm[vk] = entry
            variants.append(by_norm[vk])
        else:
            if len(vid) < len(by_norm[vk]["id"]):
                by_norm[vk]["id"] = vid
            if price and not by_norm[vk].get("pricing"):
                by_norm[vk]["pricing"] = price
            if m_rel and not by_norm[vk].get("released_on"):
                by_norm[vk]["released_on"] = m_rel
    if not is_litellm_registry_group:
        variants.sort(key=lambda v: (len(v["id"]), v["id"]))
    if is_litellm_registry_group:
        prov_title = provider_name or "Model"
        n_entries = len(variants)
        title = f"LiteLLM {prov_title} Registry Update — {n_entries} {'Entry' if n_entries == 1 else 'Entries'} Detected"
    else:
        if len(variants) > 1:
            title = _DISPLAY_SIZE.sub("", title)
        title = re.sub(r"\s+—\s+\$[0-9].*$", "", title)
        title = _DISPLAY_NOISE.sub("", title).strip(" -_") or title
    effective_prices = story_prices or card_explicit_prices
    story_pricing = effective_prices[0] if (not is_litellm_registry_group and len(effective_prices) == 1) else ""

    sources: List[Dict[str, Any]] = []
    seen_src: Set[str] = set()
    for c in cards:
        label = source_label(c)
        if label in seen_src:
            continue
        seen_src.add(label)
        link = next((lnk.get("url") for lnk in c.get("links") or [] if lnk.get("url")), "")
        sources.append({
            "label": label,
            "scanner": c.get("scanner", ""),
            "detected_at": c.get("detected_at", ""),
            "title": c.get("title", ""),
            "url": link,
            "backfill": bool(c.get("backfill")),
            "build": c.get("build", ""),
            "evidence_path": c.get("evidence_path", ""),
        })

    first_dt = _parse(first.get("detected_at", ""))
    released = catalog.released_on(key) if (catalog is not None and not is_litellm_registry_group) else None
    earliest_model_rel = min(model_release_dates) if model_release_dates else (released[0] if released else "")
    latest_model_rel = max(model_release_dates) if model_release_dates else earliest_model_rel
    released_on_str = (
        f"{earliest_model_rel} to {latest_model_rel}"
        if (is_litellm_registry_group and earliest_model_rel and latest_model_rel and earliest_model_rel != latest_model_rel)
        else earliest_model_rel
    )

    release_srcs = [c for c in cards if c.get("scanner") in RELEASE_SCANNERS]
    cutoff_str = (first_dt - RELEASE_GRACE).strftime("%Y-%m-%d")
    is_previously_released = bool(earliest_model_rel and earliest_model_rel < cutoff_str)

    # 4-Stage Taxonomy:
    # 1. REGISTRY UPDATE ("registry"): Existing models newly added to LiteLLM (or registry-only additions of older models)
    # 2. UNVERIFIED ("unverified"): Unknown model identifiers from single-source external configs or anonymous/unmapped routers
    # 3. NEW MODEL ("release"): Evidence of a genuinely new release
    # 4. LEAK ("leak"): Reserved for credible evidence of an unreleased model
    is_anonymous = key.startswith("anonymous-") or any(v["id"].lower().startswith("anonymous-") for v in variants)
    is_stealth_gateway = (
        scanners <= {"gateway-radar", "models-dev"}
        and (
            any("stealth codename" in str(c.get("subtitle", "")).lower() for c in cards)
            or (provider_slug in GENERIC_PROVIDERS and not released)
        )
    )
    pulled_from_api_all = bool(cards) and all(bool(c.get("pulled_from_api")) for c in cards)
    is_removal_story = pulled_from_api_all or any(bool(c.get("is_removal")) for c in cards)
    is_meta_diff_story = bool(cards) and all(bool(c.get("is_metadata_diff")) for c in cards)
    if intelligence_only:
        kind = (
            "registry"
            if (is_previously_released or all(card.get("event_label") == "Registry update" for card in cards))
            else "unverified"
        )
    elif is_litellm_registry_group or scanners <= {"litellm", "litellm-intelligence"} or (
        scanners <= {"litellm", "litellm-intelligence", "models-dev"} and is_previously_released
    ) or is_meta_diff_story or scanners == {"openrouter-removal"}:
        kind = "registry"
    elif scanners <= UNVERIFIED_SCANNERS or is_anonymous or is_stealth_gateway:
        kind = "unverified"
    elif (released and not is_previously_released) or release_srcs or (scanners == {"models-dev"} and not is_previously_released):
        kind = "release"
    else:
        kind = "leak"

    lead = ""
    if kind in ("leak", "release") and first.get("scanner") not in RELEASE_SCANNERS:
        if release_srcs:
            delta = (_parse(release_srcs[0].get("detected_at", "")) - first_dt).total_seconds()
            if delta >= 60:
                lead = f"{_fmt_delta(delta)} before detection on {source_label(release_srcs[0])}"
        if not lead and released and released[0] > first_dt.strftime("%Y-%m-%d"):
            days = (datetime.fromisoformat(released[0]).replace(tzinfo=timezone.utc) - first_dt).days + 1
            lead = f"{days} day{'s' if days != 1 else ''} before public release"

    # Only codenames that occur in this story's own identifiers (multi-model cards carry others)
    var_toks = {t for v in variants for t in normalize(v["id"]).split("-")}
    codenames = [] if kind == "registry" else sorted({cn for c in cards for cn in (c.get("codenames") or []) if cn in var_toks})
    updated_at_src = non_reg_cards[-1] if (kind != "registry" and non_reg_cards) else cards[-1]
    open_weights = updated_at_src.get("scanner") in OPEN_WEIGHT_SCANNERS and kind != "registry"
    stage_map = {
        "leak": "LEAK",
        "release": "HUB LISTING" if open_weights else "LISTING",
        "registry": "REGISTRY UPDATE",
        "unverified": "UNVERIFIED",
    }
    stage_word = stage_map.get(kind, "LEAK")
    if is_meta_diff_story:
        stage_word = "SPEC DIFF"
    elif is_removal_story:
        stage_word = "REMOVED"
    elif is_billing_story:
        stage_word = "BILLING PRICING"
    event_label = ""
    intelligence_cards = [card for card in cards if card.get("intelligence")]
    if intelligence_cards:
        if kind == "release":
            event_label = "Listed"
        elif intelligence_only or kind == "registry":
            event_label = intelligence_cards[-1].get("event_label", "New identifier")
        if intelligence_only:
            stage_word = event_label.upper()

    inferred = [infer_provider(v["id"]) for v in variants if v.get("id")]
    specific_inferred = [p for p in inferred if p.get("slug") not in GENERIC_PROVIDERS]
    specific_slugs = {p["slug"] for p in specific_inferred}
    if len(specific_slugs) > 1 and not is_litellm_registry_group and not intelligence_only:
        provider_name = "AI Model Identifiers"
        provider_slug = "multi"
        story_accent = "#6366f1"
    elif len(specific_slugs) == 1 and not is_litellm_registry_group and not intelligence_only:
        only_p = specific_inferred[0]
        # Prefer the actual model creator (e.g. MiniMax for concentrate/minimax-m4 or nvidia/MiniMax-H3-FP8) over resellers/quantizers
        is_third_party_quant = provider_slug == "nvidia" and only_p["slug"] != "nvidia" and bool(scanners & OPEN_WEIGHT_SCANNERS)
        if provider_slug in _HOST_ONLY_PROVIDERS or not provider_name or is_third_party_quant:
            provider_slug = only_p["slug"]
            provider_name = PROVIDER_NAMES.get(provider_slug, only_p["name"].title())
        story_accent = only_p.get("color") or lab.get("accent_color", "#38bdf8")
    else:
        story_accent = lab.get("accent_color", "#38bdf8")

    if not provider_name and not intelligence_only:
        if "openrouter" in scanners or provider_slug == "openrouter":
            provider_slug = "openrouter"
            provider_name = "OpenRouter"
        elif scanners & OPEN_WEIGHT_SCANNERS or provider_slug == "opensource":
            provider_slug = "opensource"
            provider_name = "Open-Weight"
        else:
            provider_name = PROVIDER_NAMES.get(provider_slug, "AI")

    # Propagate rich tracker metadata (OpenRouter context/modalities + Live API Account-visible / pull flags)
    context_length = int(updated_at_src.get("context_length") or 0)
    in_mods = updated_at_src.get("input_modalities") or []
    out_mods = updated_at_src.get("output_modalities") or []
    account_visible = bool(updated_at_src.get("account_visible"))
    if len(cards) > 1:
        story_pricing = str(updated_at_src.get("pricing") or "") if updated_at_src.get("scanner") in explicit_pricing_scanners else ""
    pulled_from_api = bool(cards) and all(bool(c.get("pulled_from_api")) for c in cards)
    lb_card = updated_at_src if updated_at_src.get("leaderboard_top20") else None
    insights_card = updated_at_src if updated_at_src.get("cli_insights") else None

    story_out: Dict[str, Any] = {
        "id": f"story-{key}",
        "group": key,
        "scanner": updated_at_src.get("scanner", ""),
        "scanners": sorted(s for s in scanners if s),
        "kind": kind,
        "open_weights": open_weights,
        "title": title,
        "provider_slug": provider_slug,
        "provider_name": provider_name,
        "accent_color": story_accent,
        "detected_at": first.get("detected_at", ""),
        "updated_at": updated_at_src.get("detected_at", ""),
        "first_source": sources[0]["label"] if sources else "",
        "lead": lead,
        "released_on": released_on_str,
        "pricing": story_pricing,
        "codenames": codenames,
        "models": variants[:40],
        "sources": sources,
        "active_source": {
            "scanner": updated_at_src.get("scanner", ""),
            "label": source_label(updated_at_src),
            "url": next((lnk["url"] for lnk in updated_at_src.get("links") or [] if lnk.get("url")), ""),
            "detected_at": updated_at_src.get("detected_at", ""),
        },
        "source_count": len(sources),
        "backfill": all(s["backfill"] for s in sources),
        "header": f"{stage_word} · {provider_name.upper()}".strip(" ·"),
        "card_ids": [c["id"] for c in cards],
        "event_label": event_label,
        "intelligence_only": intelligence_only,
        "candidate_only": all(card.get("candidate_only") for card in cards),
        "registry_evidence": [record for card in intelligence_cards for record in card.get("registry_evidence", [])][:40],
    }
    if context_length > 0:
        story_out["context_length"] = context_length
    if updated_at_src.get("scanner") in {"gateway-radar", "openrouter", "live-api-diff", "zai-gateway"}:
        # A family may span multiple gateways; a source-specific listing must not inherit their variants.
        group_ids = {m.get("id") for m in models}
        story_out["observed_models"] = [
            {"id": m["id"], "name": m.get("name") or m["id"]}
            for m in updated_at_src.get("models") or [] if m.get("id") and m["id"] in group_ids
        ][:40]
    if in_mods:
        story_out["input_modalities"] = in_mods
    if out_mods:
        story_out["output_modalities"] = out_mods
    if account_visible:
        story_out["account_visible"] = True
    if pulled_from_api:
        story_out["pulled_from_api"] = True
    if any(c.get("timestamp_invalid") for c in cards):
        story_out["timestamp_invalid"] = True
    if lb_card:
        story_out["leaderboard_top20"] = lb_card["leaderboard_top20"]
        story_out["leaderboard_title"] = lb_card.get("leaderboard_title") or lb_card.get("title") or "Artificial Analysis — Intelligence Index · Top 20"
        if lb_card.get("leaderboard_source"):
            story_out["leaderboard_source"] = str(lb_card["leaderboard_source"])
        if lb_card.get("leaderboard_unit") is not None:
            story_out["leaderboard_unit"] = str(lb_card["leaderboard_unit"])
        story_out["title"] = story_out["leaderboard_title"]
        story_out["accent_color"] = "#7c3aed"
    if insights_card:
        story_out["cli_insights"] = insights_card["cli_insights"]
        story_out["is_cli_insights"] = True
        story_out["insights_title"] = insights_card.get("insights_title") or insights_card.get("title") or "New CLI Insights"
        story_out["insights_tool"] = insights_card.get("insights_tool") or ""
        story_out["insights_tool_slug"] = insights_card.get("insights_tool_slug") or ""
        story_out["insights_icon_slug"] = insights_card.get("insights_icon_slug") or provider_slug
        story_out["build_transition"] = insights_card.get("build_transition") or ""
        story_out["old_version"] = insights_card.get("old_version") or ""
        story_out["new_version"] = insights_card.get("new_version") or ""
        story_out["title"] = story_out["insights_title"]
        story_out["header"] = f"CLI INSIGHTS · {(story_out['insights_tool'] or provider_name).upper()}"
        story_out["accent_color"] = str(insights_card.get("accent_color") or story_accent)
    is_removal = pulled_from_api or any(bool(c.get("is_removal")) for c in cards)
    is_metadata_diff = bool(cards) and all(bool(c.get("is_metadata_diff")) for c in cards)
    is_feature_rpc = bool(cards) and all(
        bool(c.get("is_feature_rpc")) or str(c.get("category") or "") == "feature-rpc-diff"
        for c in cards
    )
    explicit_headline = str(updated_at_src.get("card_headline") or "").strip()
    is_benchmark = bool(lb_card) or updated_at_src.get("scanner") in BENCHMARK_SCANNERS or bool(updated_at_src.get("is_benchmark"))
    org_listing_flip = any(bool(c.get("org_listing_flip")) for c in cards)
    skip_discord = (bool(cards) and all(bool(c.get("skip_discord")) for c in cards)) or is_metadata_diff
    prior_absent_at = next((str(c.get("prior_absent_at") or "").strip() for c in cards if c.get("prior_absent_at")), "")
    evidence_diffs = [
        {
            "source": source_label(c),
            "scanner": c.get("scanner", ""),
            "detected_at": c.get("detected_at", ""),
            "prior_absent_at": c.get("prior_absent_at", ""),
            "diff": str(c["evidence_diff"]),
        }
        for c in cards
        if c.get("evidence_diff")
    ][:12]
    meta_changes = [
        dict(chg)
        for c in cards
        for chg in (c.get("metadata_changes") or [])
        if isinstance(chg, dict)
    ][:12]
    if is_removal:
        story_out["is_removal"] = True
        if scanners == {"openrouter-removal"} and first.get("title"):
            story_out["title"] = str(first["title"])
    if is_metadata_diff:
        story_out["is_metadata_diff"] = True
        if first.get("title"):
            story_out["title"] = str(first["title"])
    if is_feature_rpc:
        story_out["is_feature_rpc"] = True
        story_out["header"] = "FEATURE RPC · ANTIGRAVITY" if scanners & {"antigravity", "antigravity-cli"} else f"FEATURE RPC · {provider_name.upper()}".strip(" ·")
        if explicit_headline == "New Antigravity Feature RPC":
            explicit_headline = "New Antigravity RPC"
        elif explicit_headline in ("New Antigravity CLI RPC", "New AGY CLI RPC"):
            explicit_headline = "New Antigravity CLI RPC"
        if not explicit_headline:
            if "antigravity-cli" in scanners:
                explicit_headline = "New Antigravity CLI RPC"
            elif "antigravity" in scanners:
                explicit_headline = "New Antigravity RPC"
            else:
                explicit_headline = f"New {provider_name} RPC"
    if explicit_headline:
        story_out["card_headline"] = explicit_headline
    if is_benchmark:
        story_out["is_benchmark"] = True
    if is_billing_story:
        story_out["is_billing"] = True
        story_out["header"] = f"CLOUD BILLING PRICING · {provider_name.upper()}".strip(" ·")
        bp = next((c.get("billing_pricing") for c in reversed(cards) if isinstance(c.get("billing_pricing"), dict)), None)
        if not bp:
            from tracker.scanners import HighAlphaLeakChannelsScanner

            raw_samples = [
                {"description": s, "rawDescription": s}
                for c in cards
                for s in (c.get("sku_samples") or [])
                if isinstance(s, str) and s.strip()
            ]
            bp = HighAlphaLeakChannelsScanner._summarize_billing_skus(raw_samples, title_key)
            cnt_m = re.search(r"\((\d+)\s+[^)]*SKUs?\)", str(cards[-1].get("title") or ""), re.I)
            if cnt_m and int(cnt_m.group(1)) > int(bp.get("total_skus") or 0):
                bp["total_skus"] = int(cnt_m.group(1))
        if bp:
            story_out["billing_pricing"] = bp
            if bp.get("headline_price"):
                story_out["pricing"] = str(bp["headline_price"])
        sku_samples = [s for c in cards for s in (c.get("sku_samples") or []) if isinstance(s, str)][:8]
        if sku_samples:
            story_out["sku_samples"] = sku_samples
    if org_listing_flip:
        story_out["org_listing_flip"] = True
    if skip_discord:
        story_out["skip_discord"] = True
    if prior_absent_at:
        story_out["prior_absent_at"] = prior_absent_at
    if evidence_diffs:
        story_out["evidence_diffs"] = evidence_diffs
    if meta_changes:
        story_out["metadata_changes"] = meta_changes
    if not (explicit_headline or is_removal or is_metadata_diff or is_feature_rpc or is_billing_story or lb_card or insights_card or any(m.get("uuid") for m in variants)):
        headline = observation_headline(story_out)
        if headline:
            story_out["card_headline"] = headline
    return story_out


def story_x_text(story: Dict[str, Any]) -> str:
    """Post copy that fits X's 280-character limit (optional lines are dropped until it fits)."""
    if story.get("is_billing"):
        title = str(story.get("title") or "Cloud Billing Listing").strip()
        bp = story.get("billing_pricing") if isinstance(story.get("billing_pricing"), dict) else {}
        total_skus = int(bp.get("total_skus") or 0)
        svc_lbl = str(bp.get("services_label") or "Google Cloud").strip()
        head = f"💳 {title} — {svc_lbl} Billing" + (f" ({total_skus} SKUs)" if total_skus else "")
        rows = [
            f"• {r.get('label')}: {re.sub(r'`([^`]+)`', r'\1', str(r.get('text') or ''))}"
            for r in (bp.get("rows") or [])[:3]
            if isinstance(r, dict) and r.get("text")
        ]
        body = "\n".join(rows) if rows else f"Listed in {story.get('first_source') or 'Google Cloud Billing catalog'}."
        draft = f"{head}\n\n{body}\n\nvia @StatsWire"
        if len(draft) > 280 and len(rows) > 2:
            draft = f"{head}\n\n" + "\n".join(rows[:2]) + "\n\nvia @StatsWire"
        if len(draft) > 280:
            draft = draft[:277].rstrip() + "..."
        return draft
    if story.get("cli_insights"):
        title = str(story.get("insights_title") or story.get("title") or "New CLI Insights").strip()
        ver = str(story.get("build_transition") or story.get("new_version") or "").strip()
        head = f"🔎 {title}" + (f" ({ver})" if ver else "")
        bullets = []
        for ins in (story.get("cli_insights") or [])[:3]:
            if isinstance(ins, dict):
                t = str(ins.get("topic") or "").strip()
                b = re.sub(r"\*\*([^*]+)\*\*", r"\1", str(ins.get("text") or "").strip())
                bullets.append(f"• {t}: {b}" if t else f"• {b}")
        body = "\n".join(bullets)
        draft = f"{head}\n\n{body}\n\nvia @StatsWire"
        if len(draft) > 280:
            short_bullets = "\n".join(bullets[:2])
            draft = f"{head}\n\n{short_bullets}\n\nvia @StatsWire"
        if len(draft) > 280:
            draft = draft[:277].rstrip() + "..."
        return draft
    if (story.get("intelligence_only") and story.get("kind") != "release") or story.get("candidate_only"):
        from tracker.notifiers import build_x_post_text

        first = (story.get("sources") or [{}])[0]
        return build_x_post_text({"intelligence": bool(story.get("intelligence_only")), "candidate_only": bool(story.get("candidate_only")), "models": story.get("models", []), "build_label": first.get("label", "Public registry"), "build": first.get("build", ""), "source_text": first.get("url", "")})
    when = _parse(story["detected_at"]).strftime("%d %b %H:%M UTC")
    tag = {
        "leak": "🟠 LEAK",
        "release": "🟢 LISTING",
        "registry": "🔵 REGISTRY UPDATE",
        "unverified": "⚪ UNVERIFIED",
    }.get(story["kind"], "🟠 LEAK")
    by_suffix = (
        f" by {story['provider_name']}"
        if story.get("provider_name") and story["kind"] != "registry"
        else ""
    )
    head = f"{story['card_headline']}: {story['title']}" if story.get("card_headline") else f"{tag}: {story['title']}{by_suffix}"
    others = [s["label"] for s in story["sources"][1:]]
    optional: List[Tuple[int, str]] = []  # (drop priority, line); highest priority dropped first
    if story.get("released_on"):
        optional.append((1, f"📅 Catalog / identifier date: {story['released_on']}"))
    if story.get("lead"):
        optional.append((3, f"⏱ {story['lead']}"))
    if others:
        extra = f" +{len(others) - 3}" if len(others) > 3 else ""
        optional.append((4, f"Also observed in {', '.join(others[:3])}{extra}"))
    if story.get("codenames"):
        optional.append((5, f"Codename: {', '.join(story['codenames'][:3])}"))
    shown_models = displayed_models(story)
    ckpt_models = [v for v in shown_models if v.get("uuid")]
    if ckpt_models:
        if len(ckpt_models) == 1:
            optional.append((2, f"🆔 UUID: {ckpt_models[0]['uuid']}"))
        else:
            optional.append((2, "🆔 UUIDs: " + ", ".join(v["uuid"][:8] for v in ckpt_models[:3])))
        if ckpt_models[0].get("prev_uuid"):
            optional.append((7, f"📜 Prev: {ckpt_models[0]['prev_uuid'][:8]}"))
    else:
        ids = [v["id"] for v in shown_models[:3]]
        if len(shown_models) > 1 or ("observed_models" in story and ids):
            optional.append((6, f"IDs: {', '.join(ids)}" + (f" +{len(shown_models) - 3}" if len(shown_models) > 3 else "")))
    while True:
        lines = [head, "", f"First detected {when} in {story['first_source']}"]
        lines += [line for _, line in sorted(optional)]
        lines += ["", "via @StatsWire"]
        text = "\n".join(lines)
        if len(text) <= 280 or not optional:
            return text
        optional.remove(max(optional))
