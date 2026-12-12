"""Multi-CLI release insights extractor and summarizer (Antigravity CLI, Claude Code, Codex, Gemini CLI)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import pathlib
import re
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE_DIR = REPO_ROOT / ".cache"

_CHANGELOG_HEADING_RE = re.compile(r"^##\s+\[?v?([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)\]?", re.M)
_BACKTICK_CODE_RE = re.compile(r"`([^`\n]{1,64})`")

# High-signal keywords that elevate a changelog line even if it starts with "Fixed" or generic verbs.
_HIGH_SIGNAL_KEYWORDS = (
    "--effort",
    "xhigh",
    "max effort",
    "thinkinglevel",
    "thinking_level",
    "thinking",
    "reasoning",
    "gemini-api://",
    "gemini 4",
    "gemini-4",
    "gemini-3",
    "claude",
    "opus",
    "sonnet",
    "codex",
    "gpt-5",
    "orchestrator",
    "subagent",
    "swarm",
    "cua",
    "cua-shell",
    "resolve_apps",
    "ax_menu",
    "computer_use",
    "mcp",
    "hook",
    "plugin",
    "skill",
    "acp",
    "voice",
    "remote-agent",
    "remote control",
    "compact",
    "sandbox",
    "kitty",
    "sixel",
)

# Pure bugfix/housekeeping prefixes to skip unless they carry high-signal keywords above.
_LOW_SIGNAL_PREFIXES = (
    "fixed ",
    "fix ",
    "fix:",
    "chore:",
    "chore ",
    "ci:",
    "docs:",
    "test:",
    "refactor:",
    "bump ",
    "update dependencies",
    "updated dependencies",
)

_TOPIC_RULES: List[Tuple[str, Tuple[str, ...]]] = [
    ("Dynamic Reasoning Effort", ("change reasoning effort", "reasoning effort", "--effort", "xhigh", "thinkinglevel", "ultrathink")),
    ("Conversation Maintenance", ("conversations compact", "conversations clean", "conversations list", "compaction", "transcript", "backup")),
    ("Agent Avatars & Personas", ("avatar", "pixelbot", "pixel_bot", "mascot", "swarm_bee")),
    ("Computer Use & Desktop Control", ("enable-agy-hub-cua", "cua-shell", "cua_shell", "computer_use", "ax_menu", "resolve_apps", "triple_click", "middle_click")),
    ("Cloud Chat & Tasks", ("codex --cloud", "cloud chat", "command center", "cloud tasks", "local and cloud")),
    ("Background Skills", ("run in background", "background: false", "background skill")),
    ("Remote Plugin Auth & Sessions", ("remoteplugin", "remote_plugin", "remote plugin")),
    ("Git Plugin Installs", ("/plugin install", "userplugin")),
    ("MCP Hook Metadata", ("mcp server details", "built_in", "mcp")),
    ("Bundled Task Skills", ("bundled skill", "matching codex settings")),
    ("Interactive Terminal Mods", ("picture cards for mods", "mod's pane", "ui.key", "overflowy")),
    ("Sixel Terminal Pets", ("sixel pet", "sixel")),
    ("Multi-Image TUI Paste", ("paste multiple", "image files into the tui", "image preview")),
    ("Side-by-Side Diff & Citations", ("/diff", "file citations", "markdown images")),
    ("On-Demand Subagent Models", ("subagent model", "subagent concurrency", "subagent")),
    ("Remote & Voice Control", ("voice", "dictation", "narration", "/voice", "/record", "remote-agent", "remote control", "remotecontrol", "webrtc", "sandboxwebpreview")),
    ("Terminal & UI Experience", ("/theme", "/config", "mouse", "kitty", "truecolor", "vim", "color scheme", "viewport", "terminal emulator")),
    ("Hooks, Plugins & Skills", ("hook", "plugin", "skill", "extension", "manifest")),
    ("VCS & Workspace Sync", ("jjsync", "jujutsu", "worktree", "deploymentimport", "workspace")),
    ("Model & Endpoint Support", ("gemini-api://", "custommodels", "gemini ", "claude ", "gpt-", "provider", "vertex", "endpoint", "ultra_lite", "ultra_business", "tier")),
    ("Agent & Swarm Orchestration", ("swarm", "orchestrator", "acp", "planner", "executor", "multi-agent", "steertask")),
    ("Auth, Security & Sandbox", ("sandbox", "oauth", "auth", "proxy", "permission", "license", "security", "policy")),
    ("Performance & Latency", ("latency", "startup", "cache", "concurrent", "faster", "memory", "batch")),
]


def extract_markdown_changelog_sections(text: str, max_sections: int = 8) -> Dict[str, List[str]]:
    """Parse Markdown `## X.Y.Z` sections into `{version: [bullet_lines...]}` preserving order."""
    if not text:
        return {}
    matches = list(_CHANGELOG_HEADING_RE.finditer(text))
    if not matches:
        return {}
    sections: Dict[str, List[str]] = {}
    for idx, match in enumerate(matches[:max_sections]):
        ver = match.group(1).strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else min(len(text), start + 14000)
        body = text[start:end]
        bullets = _parse_markdown_bullets(body)
        if bullets and ver not in sections:
            sections[ver] = bullets
    return sections


def _parse_markdown_bullets(body: str) -> List[str]:
    """Extract clean top-level bullet items from a changelog or GitHub release body."""
    # If a GitHub release has an explicit "## New Features" / "## Highlights" section
    # followed by "## Bug Fixes" / "## Changelog", prefer only the curated feature section
    # so raw PR commit logs never drown out user-facing release highlights.
    m_feat = re.search(r"^##+\s+(?:New Features|Highlights|Features)\s*$", body, flags=re.M | re.I)
    if m_feat:
        rest = body[m_feat.end() :]
        m_stop = re.search(r"^##+\s+(?:Bug Fixes|Fixes|Changelog|Full Changelog|Other Changes|Contributors|Documentation)\b", rest, flags=re.M | re.I)
        body = rest[: m_stop.start()] if m_stop else rest[:6000]

    bullets: List[str] = []
    current: List[str] = []
    in_code_fence = False
    for raw_line in body.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence or not stripped:
            continue
        if stripped.startswith("### ") or stripped.startswith("#### "):
            if current:
                bullets.append(_clean_bullet(" ".join(current)))
                current = []
            continue
        if re.match(r"^(?:[-*•])\s+", stripped):
            if current:
                bullets.append(_clean_bullet(" ".join(current)))
            item = re.sub(r"^(?:[-*•])\s+", "", stripped).strip()
            current = [item]
        elif current and (line.startswith("  ") or line.startswith("\t")):
            current.append(stripped)
    if current:
        bullets.append(_clean_bullet(" ".join(current)))
    return [b for b in bullets if len(b) >= 16]


def _clean_bullet(text: str) -> str:
    """Normalize whitespace, strip GitHub PR/author trailers, and keep inline code intact."""
    s = re.sub(r"\s+", " ", text).strip()
    # Strip trailing PR/author metadata like `by @user in https://...`, `(#1234, #5678)`, or trailing `@author`
    s = re.sub(r"\s+by\s+@[A-Za-z0-9_-]+\s+in\s+https?://\S+\s*$", "", s)
    s = re.sub(r"\s*\(\[?#\d+(?:,\s*#\d+)*\]?(?:\(https?://[^)]+\))?\)\s*$", "", s)
    s = re.sub(r"\s+@[A-Za-z0-9_-]+\s*$", "", s)
    # Collapse markdown links `[label](url)` -> `label`
    s = re.sub(r"\[([^\]]{1,80})\]\(https?://[^)]+\)", r"\1", s)
    return s.strip()


def extract_agy_embedded_changelog(raw_bytes: bytes, max_sections: int = 5) -> Dict[str, List[str]]:
    """Extract embedded Markdown `## 1.x.y` changelog sections directly from an `agy` binary buffer."""
    # Locate the newest `## 1.` (or `## 2.`) changelog heading followed by a bullet `- `
    m = re.search(rb"## ([1-9]\.[0-9]+\.[0-9]+)\r?\n\r?\n- ", raw_bytes)
    if not m:
        return {}
    start = m.start()
    window = raw_bytes[start : min(len(raw_bytes), start + 36000)]
    # Stop if we hit a long run of NUL/binary bytes (end of embedded string literal)
    text = re.sub(rb"[^\x09\x0a\x0d\x20-\x7e]+", b"\n", window).decode("ascii", "ignore")
    return extract_markdown_changelog_sections(text, max_sections=max_sections)


def extract_agy_cli_features(raw_bytes: bytes) -> Dict[str, List[str]]:
    """Extract notable CLI subcommands, slash commands, and effort/animation symbols from `agy` binary chunks."""
    subcommands: set[str] = set()
    slash_cmds: set[str] = set()
    flags: set[str] = set()

    for m in re.findall(rb"\bagy ([a-z][a-z0-9_-]{2,20}(?: [a-z][a-z0-9_-]{2,20})?)\b", raw_bytes):
        val = m.decode("ascii", "ignore").strip()
        if val and not val.startswith(("is ", "to ", "for ", "in ", "the ", "and ", "with ", "from ", "will ")):
            subcommands.add(f"agy {val}")

    for m in re.findall(rb"(?:^|[\s`\"'])(/[a-z][a-z0-9_-]{2,22})(?=[\s`\"'\.,;:\)])", raw_bytes):
        cmd = m.decode("ascii", "ignore").strip()
        # Keep likely TUI slash commands and exclude common filesystem/HTTP paths
        if cmd in {
            "/bin", "/usr", "/tmp", "/var", "/etc", "/dev", "/opt", "/home", "/root",
            "/api", "/v1", "/v1beta", "/v1alpha", "/v1internal", "/models", "/status",
            "/health", "/metrics", "/oauth", "/token", "/auth", "/docs", "/static",
            "/assets", "/public", "/index", "/http", "/https", "/json", "/xml",
        }:
            continue
        if len(cmd) <= 18:
            slash_cmds.add(cmd)

    for m in re.findall(rb"(--[a-z][a-z0-9-]{3,28})", raw_bytes):
        fl = m.decode("ascii", "ignore").strip()
        if not fl.startswith("--sw-") and not fl.startswith("--color-") and not fl.startswith("--font-"):
            flags.add(fl)

    return {
        "subcommands": sorted(subcommands)[:250],
        "slash_commands": sorted(slash_cmds)[:250],
        "flags": sorted(flags)[:400],
    }


def _is_high_signal_bullet(bullet: str) -> bool:
    low = bullet.lower().strip()
    if len(low) < 18:
        return False
    # Skip raw PR-number commit-log lines (e.g. `#62906 Report ...`) and GitHub trailers
    if re.match(r"^#\d+\b", low):
        return False
    if low.startswith(("full changelog", "**full changelog", "new contributors", "what's changed")):
        return False
    if any(low.startswith(p) for p in ("added ", "add ", "improved ", "improve ", "introduced ", "introduce ", "changed ", "new ", "support ", "enabled ", "enable ", "start ", "browse ", "review ", "expose ", "let ", "paste ", "preserve ")):
        return True
    if any(low.startswith(p) for p in _LOW_SIGNAL_PREFIXES):
        return any(k in low for k in ("--effort", "xhigh", "thinkinglevel", "gemini-api://", "gemini 4", "claude", "codex", "swarm", "subagent", "mcp"))
    return any(k in low for k in _HIGH_SIGNAL_KEYWORDS)


def _classify_topic(bullet: str) -> str:
    low = bullet.lower()
    for topic, keywords in _TOPIC_RULES:
        if any(k in low for k in keywords):
            return topic
    if low.startswith(("added ", "add ", "introduced ", "new ")):
        return "New Capability"
    if low.startswith(("improved ", "improve ")):
        return "Workflow Upgrade"
    if low.startswith(("changed ", "updated ")):
        return "Behavior Update"
    return "Platform Update"


def _condense_sentence(text: str, max_len: int = 320) -> str:
    """Keep the first crisp clause/sentence and highlight the core impact phrase."""
    s = text.strip()
    # Split on semicolon or sentence boundary if overly long
    if len(s) > max_len:
        for sep in ("; ", ". ", " — "):
            cut = s.find(sep)
            if 55 <= cut <= max_len:
                s = s[:cut].rstrip(".,; ") + "."
                break
    if len(s) > max_len:
        # End at a clause/word boundary with a full stop — never a mid-sentence "…".
        cut = max(s.rfind(", ", 0, max_len), s.rfind(" ", 0, max_len))
        s = s[:cut].rstrip(".,;: ") + "."
    if not s.endswith((".", "!", "?")):
        s += "."
    return s


def _deterministic_insights(
    raw_bullets: Sequence[str],
    binary_deltas: Optional[Dict[str, List[str]]] = None,
    max_items: int = 4,
) -> List[Dict[str, str]]:
    """Build crisp, structured `[{"topic": ..., "text": ...}]` insights without any LLM call."""
    filtered = [b for b in raw_bullets if _is_high_signal_bullet(b)]
    # Sort: Added / Improved first, then other high-signal items
    def _rank(b: str) -> Tuple[int, int]:
        low = b.lower()
        prio = 0 if low.startswith(("added ", "add ", "introduced ", "new ")) else (1 if low.startswith(("improved ", "improve ", "enabled ")) else 2)
        kw_hits = sum(1 for k in _HIGH_SIGNAL_KEYWORDS if k in low)
        return (prio, -kw_hits)

    filtered.sort(key=_rank)
    insights: List[Dict[str, str]] = []
    used_topics: Dict[str, int] = {}

    for b in filtered:
        if len(insights) >= max_items:
            break
        topic = _classify_topic(b)
        if used_topics.get(topic, 0) >= 1:
            continue
        used_topics[topic] = used_topics.get(topic, 0) + 1
        text = _condense_sentence(b)
        # Bold a punchy action clause if no bold markup exists yet
        if "**" not in text:
            m = re.search(r"\b(to [a-z][a-z0-9 ,/'-]{14,65}?)(?:[.,;]| while | when | instead |$)", text)
            if m:
                phrase = m.group(1).strip()
                text = text.replace(phrase, f"**{phrase}**", 1)
        insights.append({"topic": topic, "text": text})

    if not insights and binary_deltas:
        # Group compiled-in RPCs and feature flags by functional domain so each bullet
        # highlights a coherent upcoming capability (never dumping a raw ungrouped wall of names).
        grouped: Dict[str, List[str]] = {}
        for rpc in (binary_deltas.get("feature_rpcs") or []):
            topic = _classify_topic(rpc)
            if topic in ("Platform Update", "New Capability", "Workflow Upgrade"):
                topic = "Upcoming Backend RPCs"
            grouped.setdefault(topic, []).append(rpc)
        for flag in (binary_deltas.get("feature_flags") or []):
            topic = _classify_topic(flag)
            if topic in ("Platform Update", "New Capability", "Workflow Upgrade"):
                topic = "Upcoming Feature Flags"
            grouped.setdefault(topic, []).append(flag)

        for topic, items in list(grouped.items())[:max_items]:
            sample = ", ".join(f"`{x}`" for x in items[:4])
            extra = f" (+{len(items) - 4} more)" if len(items) > 4 else ""
            verb = "Compiled-in RPC / flag additions" if len(items) > 1 else "New compiled-in endpoint/flag"
            insights.append({
                "topic": topic,
                "text": f"{verb} {sample}{extra} **detected in binary diff ahead of public release**.",
            })

        if not insights:
            new_subs = binary_deltas.get("subcommands") or []
            new_flags = binary_deltas.get("flags") or []
            if new_subs:
                sample = ", ".join(f"`{s}`" for s in new_subs[:4])
                insights.append({
                    "topic": "New CLI Commands",
                    "text": f"New command strings detected in the release binary: {sample}.",
                })
            if new_flags:
                sample = ", ".join(f"`{f}`" for f in new_flags[:5])
                insights.append({
                    "topic": "New CLI Flags",
                    "text": f"New command-line flags compiled into this build: {sample}.",
                })

    return insights[:max_items]


def _llm_polish_insights(
    tool_name: str,
    old_ver: str,
    new_ver: str,
    raw_bullets: Sequence[str],
    binary_deltas: Optional[Dict[str, List[str]]] = None,
    max_items: int = 3,
) -> Optional[List[Dict[str, str]]]:
    """Optionally condense verified changelog/binary deltas into Void-Tracker-style bullets via Gemini Flash."""
    api_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return None
    # Skip live LLM network calls under pytest unless explicitly enabled
    if os.environ.get("PYTEST_CURRENT_TEST") and os.environ.get("MODELPULSE_ALLOW_LLM_TESTS") != "1":
        return None

    high_signal = [b for b in raw_bullets if _is_high_signal_bullet(b)][:12]
    if not high_signal and not binary_deltas:
        return None

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-zA-Z0-9._-]", "_", f"insight_llm_{tool_name}_{old_ver}_{new_ver}")
    cache_file = CACHE_DIR / f"{slug}.json"
    if cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(cached, list) and cached:
                return cached[:max_items]
        except Exception:
            pass

    prompt_lines = [
        f"You are summarizing a real release diff for {tool_name} ({old_ver} -> {new_ver}) for an AI engineering tracker card.",
        f"Pick the {max_items} highest-impact NEW features or capability upgrades from the verified inputs below (skip routine bugfixes).",
        "STRICT RULES:",
        "1. ONLY report facts explicitly present in the provided inputs. Never invent commands, flags, or models.",
        "2. Return ONLY a JSON array of objects: [{\"topic\": \"2-4 Word Title\", \"text\": \"One concise sentence (max 165 chars) using `backticks` for exact commands/flags/endpoints and **bold** on one key 3-7 word impact phrase.\"}]",
        "3. No markdown code fences around the JSON.",
        "",
        "Verified changelog bullets:",
        *[f"- {b}" for b in high_signal],
    ]
    if binary_deltas:
        delta_bits = {k: v[:8] for k, v in binary_deltas.items() if v}
        if delta_bits:
            prompt_lines.extend(["", f"Verified binary deltas: {json.dumps(delta_bits)}"])

    payload = {
        "contents": [{"parts": [{"text": "\n".join(prompt_lines)}]}],
        "generationConfig": {
            "temperature": 0.1,
            "maxOutputTokens": 600,
            "responseMimeType": "application/json",
        },
    }
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "ModelPulse-Insights/2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
        raw_txt = "".join(str(p.get("text") or "") for p in parts).strip()
        raw_txt = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_txt, flags=re.S).strip()
        parsed = json.loads(raw_txt)
        if not isinstance(parsed, list):
            return None
        cleaned: List[Dict[str, str]] = []
        for row in parsed[:max_items]:
            if not isinstance(row, dict):
                continue
            topic = str(row.get("topic") or "").strip()[:48]
            text = str(row.get("text") or "").strip()[:220]
            if topic and len(text) >= 16:
                cleaned.append({"topic": topic, "text": text})
        if cleaned:
            try:
                cache_file.write_text(json.dumps(cleaned, indent=2), encoding="utf-8")
            except Exception:
                pass
            return cleaned
    except Exception:
        return None
    return None


def summarize_cli_insights(
    tool_name: str,
    old_ver: str,
    new_ver: str,
    raw_bullets: Sequence[str],
    binary_deltas: Optional[Dict[str, List[str]]] = None,
    max_items: int = 3,
    use_llm: bool = True,
) -> List[Dict[str, str]]:
    """Produce concise, verified CLI insights (Gemini Flash polish with deterministic fallback)."""
    if use_llm:
        polished = _llm_polish_insights(
            tool_name=tool_name,
            old_ver=old_ver,
            new_ver=new_ver,
            raw_bullets=raw_bullets,
            binary_deltas=binary_deltas,
            max_items=max_items,
        )
        if polished:
            return polished
    return _deterministic_insights(raw_bullets, binary_deltas=binary_deltas, max_items=max_items)


def build_cli_insights_card(
    *,
    tool_slug: str,
    tool_name: str,
    provider_slug: str,
    provider_name: str,
    accent_color: str,
    old_version: str,
    new_version: str,
    insights: List[Dict[str, str]],
    evidence: str,
    source_text: str,
    links: List[Dict[str, str]],
    detected_at: str,
    changelog_version: str = "",
    skip_discord: bool = False,
    icon_slug: str = "",
    scanner_name: str = "",
) -> Dict[str, Any]:
    """Construct a standardized ModelPulse `cli-insights` card payload."""
    transition = f"{old_version} -> {new_version}" if old_version and old_version != new_version else new_version
    card_id = re.sub(
        r"[^a-zA-Z0-9._-]",
        "_",
        f"cli-insights-{tool_slug}-{old_version or 'init'}-{new_version}",
    )
    title = f"New {tool_name} Insights"
    subtitle = f"Version {transition}"
    if changelog_version and changelog_version != new_version:
        subtitle = f"Version {transition} (embedded v{changelog_version} notes)"
    card: Dict[str, Any] = {
        "id": card_id,
        "category": "cli-insights",
        "scanner": scanner_name or f"{tool_slug}-insights",
        "header": f"CLI INSIGHTS · {tool_name.upper()}",
        "title": title,
        "insights_title": title,
        "insights_tool": tool_name,
        "insights_tool_slug": tool_slug,
        "insights_icon_slug": icon_slug or provider_slug,
        "subtitle": subtitle,
        "build_label": "Version",
        "build_transition": transition,
        "old_version": old_version,
        "new_version": new_version,
        "cli_insights": insights,
        "is_cli_insights": True,
        "models": [{"id": f"{tool_slug}@{new_version}", "name": f"{tool_name} {transition}"}],
        "evidence": evidence,
        "source_text": source_text,
        "disclaimer_1": f"Verified feature diff between official {tool_name} releases ({transition}).",
        "disclaimer_2": "Summarized directly from official release notes and compiled CLI artifacts.",
        "provider_name": provider_name,
        "provider_slug": provider_slug,
        "accent_color": accent_color,
        "links": links,
        "detected_at": detected_at or datetime.now(timezone.utc).isoformat(),
    }
    if skip_discord:
        card["skip_discord"] = True
    return card
