"""Notification & social post generators (Discord Rich Embeds, Telegram, X/Twitter copy text)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple


_DEFAULT_REPO_NAME = (os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse").split("/")[-1] or "modelpulse").strip()
_DEFAULT_LOGO_BASE = f"https://statswire.github.io/{_DEFAULT_REPO_NAME}/logos"

PROVIDER_LOGOS: Dict[str, str] = {
    "google": f"{_DEFAULT_LOGO_BASE}/google.png",
    "antigravity": f"{_DEFAULT_LOGO_BASE}/antigravity.png",
    "anthropic": f"{_DEFAULT_LOGO_BASE}/anthropic.png",
    "openai": f"{_DEFAULT_LOGO_BASE}/openai.png",
    "qwen": f"{_DEFAULT_LOGO_BASE}/qwen.png",
    "deepseek": f"{_DEFAULT_LOGO_BASE}/deepseek.png",
    "meta": f"{_DEFAULT_LOGO_BASE}/meta.png",
    "mistral": f"{_DEFAULT_LOGO_BASE}/mistral.png",
    "xai": f"{_DEFAULT_LOGO_BASE}/xai.png",
    "microsoft": f"{_DEFAULT_LOGO_BASE}/microsoft.png",
    "azure": f"{_DEFAULT_LOGO_BASE}/azure.png",
    "nvidia": f"{_DEFAULT_LOGO_BASE}/nvidia.png",
    "amazon": f"{_DEFAULT_LOGO_BASE}/amazon.png",
    "kimi": f"{_DEFAULT_LOGO_BASE}/kimi.png",
    "zai": f"{_DEFAULT_LOGO_BASE}/zai.png",
    "minimax": f"{_DEFAULT_LOGO_BASE}/minimax.png",
    "cohere": f"{_DEFAULT_LOGO_BASE}/cohere.png",
    "perplexity": f"{_DEFAULT_LOGO_BASE}/perplexity.png",
    "openrouter": f"{_DEFAULT_LOGO_BASE}/openrouter.png",
    "cursor": f"{_DEFAULT_LOGO_BASE}/cursor.png",
    "opencode": f"{_DEFAULT_LOGO_BASE}/opencode.png",
    "opensource": f"{_DEFAULT_LOGO_BASE}/opensource.png",
}


def _provider_logo_url(slug: str, github_user: str = "statswire") -> str:
    clean = (slug or "opensource").lower().strip()
    target = clean if clean in PROVIDER_LOGOS else "opensource"
    repo_name = (os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse").split("/")[-1] or "modelpulse").strip()
    return f"https://{github_user}.github.io/{repo_name}/logos/{target}.png"


def hex_to_discord_color(hex_str: str) -> int:
    """Convert '#38bdf8' to integer color for Discord embeds."""
    clean = hex_str.lstrip("#")
    try:
        return int(clean, 16)
    except ValueError:
        return 0x38BDF8


def _format_checkpoint_blockquote(ckpt_items: List[Dict[str, Any]], resolved_provider: str = "") -> List[str]:
    """Render Discord blockquote lines for Arena RFC 9562 UUIDv7 checkpoint detections."""
    if not ckpt_items:
        return []
    first = ckpt_items[0]
    raw_org = first.get("org") or "unknown"
    org_note = (
        f" ({resolved_provider})"
        if resolved_provider and resolved_provider.lower() != raw_org.lower()
        else ""
    )
    raw_prov = first.get("arena_provider") or "unknown"
    q_lines = [
        f"> 🏛️ **Organization:** `{raw_org}`{org_note}",
        f"> ⚙️ **Provider:** `{raw_prov}`",
    ]
    if len(ckpt_items) == 1:
        ts_note = f" *(minted `{first['minted_at']}`)*" if first.get("minted_at") else ""
        q_lines.append(f"> 🆔 **New Checkpoint UUID:** `{first['uuid']}`{ts_note}")
    else:
        for idx, item in enumerate(ckpt_items):
            tag = chr(65 + idx) if idx < 26 else str(idx + 1)
            ts_note = f" *(minted `{item['minted_at']}`)*" if item.get("minted_at") else ""
            q_lines.append(f"> 🆔 **Checkpoint {tag} UUID:** `{item['uuid']}`{ts_note}")
    if first.get("prev_uuid"):
        prev_ts = f" *(minted `{first['prev_minted_at']}`)*" if first.get("prev_minted_at") else ""
        q_lines.append(f"> 📜 **Previous UUID:** `{first['prev_uuid']}`{prev_ts}")
    return q_lines


def build_discord_embed(card: Dict[str, Any], github_user: str = "statswire") -> Dict[str, Any]:
    """
    Build a Discord webhook embed matching the exact LuminaBench-style diff card layout.
    """
    ckpt_items = [m for m in card.get("models", [])[:6] if m.get("uuid")]
    models_lines = []
    for item in card.get("models", [])[:15]:
        label = item.get("name", item["id"])
        mid = item["id"]
        models_lines.append(f"• **{label}** — `{mid}`")

    extra_count = len(card.get("models", [])) - 15
    if extra_count > 0:
        models_lines.append(f"*...and {extra_count} more identifiers*")

    links_row = []
    for lnk in card.get("links", []):
        if lnk.get("label") and lnk.get("url"):
            links_row.append(f"[{lnk['label']}]({lnk['url']})")
    links_md = " · ".join(links_row)

    desc_parts = [
        f"**{card.get('subtitle', 'Verified build comparison')}**",
        "",
    ]
    if ckpt_items:
        desc_parts.extend(_format_checkpoint_blockquote(ckpt_items, card.get("provider_name", "")))
        desc_parts.append("")
    desc_parts.extend(
        [
            f"**{card.get('build_label', 'Build')}:** `{card.get('build_transition', 'latest')}`",
            "",
            "\n".join(models_lines),
            "",
            f"**Evidence:** `{card.get('evidence', 'binary/strings')}`",
            f"**Source:** {card.get('source_text', 'official public release archive.')}",
            "",
            card.get(
                "disclaimer_1",
                "Verified differences between existing builds; this is not a newly published release announcement.",
            ),
            "",
            card.get(
                "disclaimer_2",
                "Compiled-in names and identifiers. This does not confirm model rollout or account access.",
            ),
        ]
    )
    if links_md:
        desc_parts.extend(["", links_md])

    desc_parts.extend(
        [
            "",
            "Developed by [@StatsWire](https://x.com/StatsWire) on X · Join Discord: [discord.gg/UAxbnVZBTV](https://discord.gg/UAxbnVZBTV)",
        ]
    )

    provider_slug = card.get("provider_slug", "google")
    thumb_url = _provider_logo_url(provider_slug, github_user=github_user)

    embed: Dict[str, Any] = {
        "author": {
            "name": card.get("header", "DESKTOP DIFF · GOOGLE"),
        },
        "title": (
            f"[CODENAME: {', '.join(card['codenames'])}] {card.get('title', 'New Model Detected')}"
            if card.get("codenames")
            else card.get("title", "New Model Detected")
        )[:256],
        "description": "\n".join(desc_parts),
        "color": hex_to_discord_color(card.get("accent_color", "#38bdf8")),
        "thumbnail": {"url": thumb_url},
        "timestamp": card.get("detected_at"),
    }
    if card.get("links"):
        embed["url"] = card["links"][0]["url"]

    return embed


def build_x_post_text(card: Dict[str, Any]) -> str:
    """
    Generate a punchy, ready-to-post X / Twitter breaking-news draft for a diff card.
    """
    if card.get("intelligence") or card.get("candidate_only"):
        identifiers = [model["id"] for model in card.get("models", [])[:5]]
        source = card.get("build_label") or card.get("scanner", "public source")
        build = str(card.get("build", ""))[:12]
        qualifier = "unverified candidate" if card.get("candidate_only") else "registry evidence"
        url = card.get("source_text", "")
        while True:
            draft = f"{source} {build}: {', '.join(identifiers)}\n\n{qualifier}, not a model launch. availability and lab ownership still need verification.\n{url}".strip()
            if len(draft) <= 280 or len(identifiers) <= 1:
                break
            identifiers.pop()
        if len(draft) > 280:
            draft = f"{qualifier}, not a launch: {', '.join(identifiers)}\n{url}"
        return draft
    header = card.get("header", "MODEL DIFF")
    title = card.get("title", "New Model")
    transition = card.get("build_transition", "")
    evidence = card.get("evidence", "")
    models = card.get("models", [])

    bullets = []
    for m in models[:6]:
        bullets.append(f"• {m.get('name', m['id'])} ({m['id']})")
    if len(models) > 6:
        bullets.append(f"• +{len(models) - 6} more variants")

    lines = [
        f"🚨 {header}",
        f"{title} spotted in {card.get('build_label', 'Build')} {transition}!",
        "",
        *bullets,
        "",
        f"Evidence: {evidence}",
        f"Source: {card.get('source_text', 'Official public release feed')}",
        "",
        "Tracked by @StatsWire",
    ]
    return "\n".join(lines)


def build_intelligence_embed(card: Dict[str, Any], github_user: str = "statswire") -> Dict[str, Any]:
    evidence = card.get("registry_evidence", [])
    excerpt = evidence[0] if evidence else {}
    lines = [
        f"**Build:** `{card.get('build', '')}`",
        f"**Provider:** {card.get('provider_name', 'Unattributed')} ({card.get('provider_evidence', '')})",
        f"**First present in inspected builds:** {card.get('first_seen', '')}",
        f"**Observed:** {card.get('observed_at', '')}",
        "**Identifiers:** " + ", ".join(f"`{model['id']}`" for model in card.get("models", [])[:12]),
        f"**File:** `{excerpt.get('file_path', '')}`",
        f"**Artifact SHA-256:** `{card.get('artifact_sha256', '')}`",
        f"**Verification:** {card.get('verification', '')}",
        f"**Retained evidence:** `{card.get('evidence_path', '')}`",
        f"**Source:** {card.get('source_text', '')}",
        "```text\n" + str(excerpt.get("excerpt", "")).replace("```", "'''")[:900] + "\n```",
        "Static registry discovery, not an official model launch or lab-ownership claim.",
    ]
    if card.get("sightings"):
        lines.append("**Other sightings:** " + ", ".join(sighting["source"] for sighting in card["sightings"]))
    lines.append("**Timestamp basis:** " + card.get("timestamp_source", "Upstream build metadata"))
    confidence = card.get("confidence", {})
    lines.append("**Confidence:** " + "; ".join(f"{dimension}: {value.get('level', 'unknown')}" for dimension, value in confidence.items()))
    return {"title": f"{card.get('event_label', 'New identifier')}: {card.get('family', '')}"[:256], "description": "\n".join(lines)[:4000], "url": card.get("source_text", ""), "color": 0x0891B2, "timestamp": card.get("observed_at"), "fields": [{"name": "X draft (manual only)", "value": build_x_post_text(card)[:1024]}]}


PROVIDER_DISCORD_COLORS: Dict[str, int] = {
    "google": 0xEAB308,
    "openai": 0x10B981,
    "anthropic": 0xF97316,
    "xai": 0xE2E8F0,
    "meta": 0x3B82F6,
    "deepseek": 0x38BDF8,
    "mistral": 0xFA520F,
    "qwen": 0x3B82F6,
    "kimi": 0x6366F1,
    "nvidia": 0x84CC16,
    "microsoft": 0x38BDF8,
    "azure": 0x38BDF8,
    "amazon": 0xF59E0B,
    "zai": 0x22E55E,
    "minimax": 0xF43F5E,
    "openrouter": 0xA3E635,
    "opensource": 0x34D399,
}


def build_story_embed(story: Dict[str, Any], github_user: str = "statswire") -> Dict[str, Any]:
    """Authentic live-drop tracker Discord embed: bold New <Provider> Model + raw bullets + relative timestamp."""
    if story.get("leaderboard_top20"):
        lb_title = str(story.get("leaderboard_title") or story.get("title") or "Artificial Analysis — Intelligence Index · Top 20")
        lb_lines: List[str] = []
        medals = {1: "🥇", 2: "🥈", 3: "🥉"}
        for r in story["leaderboard_top20"][:20]:
            try:
                rank = int(r.get("rank", 0))
            except (TypeError, ValueError):
                rank = 0
            name = str(r.get("name") or r.get("slug") or "").strip()
            try:
                score = float(r.get("score") or 0.0)
            except (TypeError, ValueError):
                score = 0.0
            try:
                delta = int(r.get("delta") or 0)
            except (TypeError, ValueError):
                delta = 0
            prefix = medals.get(rank, f"**{rank}.**")
            if r.get("is_new"):
                suffix = " · **NEW ENTRY**"
            elif delta > 0:
                suffix = f" · ↑{delta}"
            elif delta < 0:
                suffix = f" · ↓{abs(delta)}"
            else:
                suffix = ""
            lb_lines.append(f"{prefix} {name} — `{score:.2f}`{suffix}")
        lb_lines.extend([
            "",
            f"Data: [Artificial Analysis](https://artificialanalysis.ai/leaderboards/models) · Developed by [@StatsWire](https://x.com/StatsWire) on X · Join Discord: [discord.gg/UAxbnVZBTV](https://discord.gg/UAxbnVZBTV) · [Live Tracker](https://{github_user}.github.io/{_DEFAULT_REPO_NAME}/)",
        ])
        return {
            "title": lb_title[:256],
            "description": "\n".join(lb_lines)[:4000],
            "color": 0x7C3AED,
            "url": "https://artificialanalysis.ai/leaderboards/models",
            "timestamp": story.get("updated_at") or story.get("detected_at"),
        }

    if story.get("cli_insights"):
        ins_title = str(story.get("insights_title") or story.get("title") or "New CLI Insights").strip()
        ep = _epoch(story.get("updated_at") or story.get("detected_at", ""))
        ver_trans = str(story.get("build_transition") or story.get("new_version") or "").strip()
        ins_lines: List[str] = []
        if ep > 0:
            ins_lines.append(f"**Discovered:** <t:{ep}:F>")
        if ver_trans:
            ins_lines.append(f"**Version:** `{ver_trans}`")
        ins_lines.append("")
        for item in (story.get("cli_insights") or [])[:5]:
            if isinstance(item, dict):
                topic = str(item.get("topic") or "").strip()
                body = str(item.get("text") or "").strip()
                if topic and body:
                    ins_lines.append(f"• {topic}: {body}")
                elif body:
                    ins_lines.append(f"• {body}")
        ins_lines.extend([
            "",
            f"Developed by [@StatsWire](https://x.com/StatsWire) on X · Join Discord: [discord.gg/UAxbnVZBTV](https://discord.gg/UAxbnVZBTV) · [Live Tracker](https://{github_user}.github.io/{_DEFAULT_REPO_NAME}/)",
        ])
        icon_slug = str(story.get("insights_icon_slug") or story.get("provider_slug") or "google").lower().strip()
        srcs = story.get("sources") or []
        link_url = str((srcs[0].get("url") if srcs and isinstance(srcs[0], dict) else "") or f"https://{github_user}.github.io/{_DEFAULT_REPO_NAME}/")
        return {
            "title": ins_title[:256],
            "description": "\n".join(ins_lines)[:4000],
            "color": hex_to_discord_color(str(story.get("accent_color") or "#4285F4")),
            "thumbnail": {"url": _provider_logo_url(icon_slug, github_user=github_user)},
            "url": link_url,
            "timestamp": story.get("updated_at") or story.get("detected_at"),
        }

    ckpt_items = [v for v in story.get("models", [])[:6] if v.get("uuid")]
    slug = str(story.get("provider_slug") or "opensource").lower().strip()
    prov_name = str(story.get("provider_name") or slug.title() or "AI").strip()
    models = story.get("models") or []
    ep = _epoch(story.get("updated_at") or story.get("detected_at", ""))

    _reg_scanners = {"models-dev-api", "models-dev-git", "litellm", "litellm-intelligence"}
    story_sources = story.get("sources") or []
    non_reg_sources = [s for s in story_sources if str(s.get("scanner") or "").lower() not in _reg_scanners]
    latest_non_reg = max(non_reg_sources, key=lambda s: str(s.get("detected_at") or ""), default=None)
    src_lbl = str(
        (latest_non_reg.get("label") if latest_non_reg and (
            (story_sources and str(story_sources[0].get("scanner") or "").lower() in _reg_scanners)
            or str(latest_non_reg.get("detected_at") or "") > str(story_sources[0].get("detected_at") or "")
        ) else "")
        or story.get("first_source")
        or ""
    ).strip()

    lines: List[str] = []
    if ep > 0:
        src_suffix = f" · `{src_lbl}`" if src_lbl else ""
        lines.append(f"**Discovered:** <t:{ep}:F> (<t:{ep}:R>){src_suffix}")
        lines.append("")

    if ckpt_items:
        slot_label = ckpt_items[0].get("host_slot") or story.get("title", "")
        if slot_label:
            lines.append(f"**{slot_label}**")
        lines.extend(_format_checkpoint_blockquote(ckpt_items, prov_name))
    else:
        for v in models[:12]:
            mid = str(v.get("id") or v.get("name") or "").strip()
            if mid:
                lines.append(f"• **`{mid}`**")
        if len(models) > 12:
            lines.append(f"*+{len(models) - 12} more*")

    if story.get("pulled_from_api"):
        lines.extend(["", "Pulled from account-visible API (transient staging ID)."])
    elif story.get("account_visible"):
        lines.extend(["", "Account-visible listing."])

    _mod_emoji = {"text": "✍️", "image": "🖼️", "video": "🎬", "audio": "🎙️", "file": "📄"}
    spec_lines: List[str] = []
    if story.get("context_length"):
        try:
            spec_lines.append(f"• Context: **{int(story['context_length']):,}**")
        except (TypeError, ValueError):
            pass
    if story.get("input_modalities"):
        in_str = " ".join(_mod_emoji.get(str(m).lower(), str(m).title()) for m in story["input_modalities"])
        spec_lines.append(f"• Input: {in_str}")
    if story.get("output_modalities"):
        out_str = " ".join(_mod_emoji.get(str(m).lower(), str(m).title()) for m in story["output_modalities"])
        spec_lines.append(f"• Output: {out_str}")
    if spec_lines:
        lines.extend(["", *spec_lines])

    meta_bits: List[str] = []
    if story.get("pricing"):
        meta_bits.append(f"Pricing: `{story['pricing']}`")
    if story.get("codenames"):
        meta_bits.append(f"Codename: `{', '.join(story['codenames'])}`")
    if story.get("lead"):
        meta_bits.append(f"Lead time: {story['lead']}")
    if meta_bits:
        lines.extend(["", " · ".join(meta_bits)])

    if story.get("registry_evidence"):
        record = story["registry_evidence"][0]
        lines.append(f"**Evidence:** `{record.get('file_path', '')}` (`{str(record.get('build', ''))[:12]}`)")

    srcs = []
    for s in story.get("sources", [])[:6]:
        label = f"[{s['label']}]({s['url']})" if s.get("url") else s["label"]
        srcs.append(label)
    if srcs:
        lines.extend(["", f"**Source:** {' · '.join(srcs)}"])

    lines.extend(["", f"Developed by [@StatsWire](https://x.com/StatsWire) on X · Join Discord: [discord.gg/UAxbnVZBTV](https://discord.gg/UAxbnVZBTV) · [Live Tracker](https://{github_user}.github.io/model-tracker/)"])

    from tracker.card_renderer import resolve_card_headline

    embed_title = resolve_card_headline(story)

    color = PROVIDER_DISCORD_COLORS.get(slug, hex_to_discord_color(str(story.get("accent_color") or "#38bdf8")))
    embed: Dict[str, Any] = {
        "title": embed_title[:256],
        "description": "\n".join(lines)[:4000],
        "color": color,
        "thumbnail": {"url": _provider_logo_url(slug, github_user=github_user)},
        "timestamp": story.get("detected_at"),
    }
    first_url = next((s["url"] for s in story.get("sources", []) if s.get("url")), "")
    if first_url:
        embed["url"] = first_url
    return embed


def _epoch(iso: str) -> int:
    try:
        dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00"))
        return int((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
    except Exception:
        return 0


def build_multipart_webhook_body(
    payload: Dict[str, Any],
    filename: str,
    png_bytes: bytes,
) -> Tuple[bytes, str]:
    """Build a pure-stdlib multipart/form-data body for Discord webhook payload_json + files[0]."""
    boundary = f"----ModelPulseBoundary{uuid.uuid4().hex}"
    parts: List[bytes] = [
        f"--{boundary}\r\n".encode("utf-8"),
        b'Content-Disposition: form-data; name="payload_json"\r\n',
        b"Content-Type: application/json\r\n\r\n",
        json.dumps(payload).encode("utf-8"),
        b"\r\n",
        f"--{boundary}\r\n".encode("utf-8"),
        f'Content-Disposition: form-data; name="files[0]"; filename="{filename}"\r\n'.encode("utf-8"),
        b"Content-Type: image/png\r\n\r\n",
        png_bytes,
        b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _post_discord_request(url: str, data: bytes, content_type: str) -> bool:
    for attempt in range(2):
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": content_type,
                "User-Agent": "ModelPulse-Tracker/2.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status in (200, 204)
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt == 0:
                retry_after = float(exc.headers.get("Retry-After", "1.5") or "1.5")
                time.sleep(min(max(retry_after, 0.5), 5.0))
                continue
            raise
    return False


def send_discord_webhook(
    cards: List[Dict[str, Any]],
    webhook_url: Optional[str] = None,
    github_user: str = "statswire",
    embed_builder: Callable[..., Dict[str, Any]] = build_discord_embed,
    attach_card: bool = True,
) -> bool:
    """
    Send 1 or more diff cards / stories to a Discord Webhook URL.
    When attach_card=True and Pillow is available, renders and attaches a high-res
    @StatsWire PNG card inline inside each Discord message.
    Reads DISCORD_WEBHOOK_URL from environment if not passed explicitly.
    Never logs or exposes the webhook URL.
    """
    url = (webhook_url or os.environ.get("DISCORD_WEBHOOK_URL") or "").strip()
    if not url or not cards:
        return False

    renderer = None
    filename_fn = None
    if attach_card:
        try:
            from tracker.card_renderer import card_filename, render_alert_card_png

            renderer = render_alert_card_png
            filename_fn = card_filename
        except Exception:
            renderer = None

    if renderer is not None and filename_fn is not None:
        all_ok = True
        for idx, item in enumerate(cards):
            embed = embed_builder(item, github_user=github_user)
            png_bytes: Optional[bytes] = None
            try:
                png_bytes = renderer(item)
            except Exception as exc:
                print(f"[ModelPulse] Card render fallback (text-only embed): {exc}")
            if png_bytes:
                fname = filename_fn(item)
                embed = dict(embed)
                embed["image"] = {"url": f"attachment://{fname}"}
                payload = {
                    "username": "Stats Wire Model Tracker",
                    "embeds": [embed],
                    "attachments": [{"id": 0, "filename": fname}],
                }
                body, content_type = build_multipart_webhook_body(payload, fname, png_bytes)
                if not _post_discord_request(url, body, content_type):
                    all_ok = False
            else:
                payload = {"username": "Stats Wire Model Tracker", "embeds": [embed]}
                if not _post_discord_request(url, json.dumps(payload).encode("utf-8"), "application/json"):
                    all_ok = False
            if idx + 1 < len(cards):
                time.sleep(0.35)
        return all_ok

    # Fallback: Discord allows up to 10 JSON embeds per message
    for i in range(0, len(cards), 10):
        batch = cards[i : i + 10]
        payload = {
            "username": "Stats Wire Model Tracker",
            "embeds": [embed_builder(c, github_user=github_user) for c in batch],
        }
        if not _post_discord_request(url, json.dumps(payload).encode("utf-8"), "application/json"):
            return False
    return True
