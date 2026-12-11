"""Static Atom 1.0 and JSON Feed 1.1 generator for ModelPulse."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import pathlib
import re
from typing import Any, Dict, List
import urllib.parse
import uuid
from xml.sax.saxutils import escape as _xml_escape


_SAFE_SLUG_RE = re.compile(r"[^a-z0-9_-]")


def _atomic_write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8", newline="\n")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _normalize_iso(raw: str, fallback: str) -> str:
    val = (raw or "").strip() or fallback
    if not val:
        return datetime.now(timezone.utc).isoformat()
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception:
        return fallback or datetime.now(timezone.utc).isoformat()


def _story_headline(story: Dict[str, Any]) -> str:
    prov = str(story.get("provider_name") or "AI").strip()
    title = str(story.get("title") or story.get("group") or story.get("id") or "Model Drop").strip()
    if story.get("is_metadata_diff") or story.get("is_removal") or story.get("leaderboard_top20") or story.get("cli_insights"):
        return title
    if story.get("is_feature_rpc"):
        return f"[Feature RPC · {prov}] {title}"
    if story.get("card_headline"):
        return f"[{story['card_headline']}] {title}"
    stage = {
        "leak": "Leak",
        "release": "Hub Listing" if story.get("open_weights") else "Listing",
        "unverified": "Early Signal",
        "registry": "Registry Update",
    }.get(str(story.get("kind") or "leak"), "Model Drop")
    return f"[{stage} · {prov}] {title}"


def _story_summary_text(story: Dict[str, Any]) -> str:
    parts: List[str] = []
    if story.get("first_source"):
        parts.append(f"Source: {story['first_source']}")
    if story.get("lead"):
        parts.append(f"Lead: {story['lead']}")
    if story.get("cli_insights"):
        if story.get("build_transition"):
            parts.append(f"Version: {story['build_transition']}")
        for ins in (story.get("cli_insights") or [])[:4]:
            if isinstance(ins, dict):
                topic = str(ins.get("topic") or "").strip()
                text = str(ins.get("text") or "").strip()
                parts.append(f"- {topic}: {text}" if topic else f"- {text}")
        return "\n".join(parts) or str(story.get("title") or "")
    from tracker.stories import displayed_models
    models = [str(m.get("id") or m.get("name") or "").strip() for m in displayed_models(story)[:10]]
    models = [m for m in models if m]
    if models:
        parts.append("Models: " + ", ".join(models))
    if story.get("context_length"):
        parts.append(f"Context: {int(story['context_length']):,}")
    if story.get("pricing"):
        parts.append(f"Pricing: {story['pricing']}")
    if story.get("prior_absent_at"):
        parts.append(f"Prior absent at: {story['prior_absent_at']}")
    for chg in (story.get("metadata_changes") or [])[:4]:
        parts.append(f"Change {chg.get('field', '')}: {chg.get('before', '')} -> {chg.get('after', '')}")
    diffs = story.get("evidence_diffs") or []
    if diffs and isinstance(diffs[0], dict) and diffs[0].get("diff"):
        snippet = "\n".join(str(diffs[0]["diff"]).splitlines()[:6])
        parts.append("Diff:\n" + snippet)
    return "\n".join(parts) or str(story.get("title") or "")


def _story_url(site_url: str, story: Dict[str, Any]) -> str:
    slug = str(story.get("group") or story.get("id") or "").strip()
    return f"{site_url}/#model/{urllib.parse.quote(slug, safe='-_.')}" if slug else f"{site_url}/"


def _render_atom_xml(
    title: str,
    subtitle: str,
    self_url: str,
    home_url: str,
    updated_iso: str,
    stories: List[Dict[str, Any]],
    site_url: str,
) -> str:
    lines: List[str] = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom">',
        f"  <id>{_xml_escape(self_url)}</id>",
        f"  <title>{_xml_escape(title)}</title>",
        f"  <subtitle>{_xml_escape(subtitle)}</subtitle>",
        f"  <updated>{_xml_escape(updated_iso)}</updated>",
        f'  <link rel="self" type="application/atom+xml" href="{_xml_escape(self_url, {"\"": "&quot;"})}" />',
        f'  <link rel="alternate" type="text/html" href="{_xml_escape(home_url, {"\"": "&quot;"})}" />',
        "  <generator>Stats Wire Model Tracker</generator>",
    ]
    for s in stories:
        sid = str(s.get("id") or s.get("group") or uuid.uuid4().hex)
        headline = _story_headline(s)
        link_url = _story_url(site_url, s)
        pub_iso = _normalize_iso(str(s.get("detected_at") or ""), updated_iso)
        upd_iso = _normalize_iso(str(s.get("updated_at") or pub_iso), updated_iso)
        author_name = str(s.get("provider_name") or "@StatsWire").strip() or "@StatsWire"
        kind = str(s.get("kind") or "leak")
        prov_slug = str(s.get("provider_slug") or "opensource")
        summary = _story_summary_text(s)
        lines.extend([
            "  <entry>",
            f"    <id>{_xml_escape(f'urn:modelpulse:story:{sid}')}</id>",
            f"    <title>{_xml_escape(headline)}</title>",
            f'    <link rel="alternate" type="text/html" href="{_xml_escape(link_url, {"\"": "&quot;"})}" />',
            f"    <published>{_xml_escape(pub_iso)}</published>",
            f"    <updated>{_xml_escape(upd_iso)}</updated>",
            f"    <author><name>{_xml_escape(author_name)}</name></author>",
            f'    <category term="{_xml_escape(kind, {"\"": "&quot;"})}" />',
            f'    <category term="{_xml_escape(prov_slug, {"\"": "&quot;"})}" />',
            f"    <summary type=\"text\">{_xml_escape(summary)}</summary>",
            "  </entry>",
        ])
    lines.append("</feed>")
    return "\n".join(lines) + "\n"


def _render_json_feed(
    site_url: str,
    updated_iso: str,
    stories: List[Dict[str, Any]],
) -> Dict[str, Any]:
    items: List[Dict[str, Any]] = []
    for s in stories:
        sid = str(s.get("id") or s.get("group") or "")
        link_url = _story_url(site_url, s)
        srcs = s.get("sources") or []
        ext_url = next((str(src.get("url")) for src in srcs if isinstance(src, dict) and src.get("url")), link_url)
        pub_iso = _normalize_iso(str(s.get("detected_at") or ""), updated_iso)
        upd_iso = _normalize_iso(str(s.get("updated_at") or pub_iso), updated_iso)
        tags = [t for t in (s.get("kind"), s.get("provider_slug")) if t]
        if s.get("open_weights"):
            tags.append("open-weights")
        if s.get("is_removal"):
            tags.append("removal")
        if s.get("is_metadata_diff"):
            tags.append("spec-diff")
        if s.get("is_benchmark"):
            tags.append("benchmark")
        items.append({
            "id": sid,
            "url": link_url,
            "external_url": ext_url,
            "title": _story_headline(s),
            "content_text": _story_summary_text(s),
            "date_published": pub_iso,
            "date_modified": upd_iso,
            "tags": tags,
            "authors": [{"name": str(s.get("provider_name") or "@StatsWire")}],
            "_modelpulse": {
                "group": s.get("group"),
                "kind": s.get("kind"),
                "provider_slug": s.get("provider_slug"),
                "provider_name": s.get("provider_name"),
                "models": [m.get("id") for m in (s.get("models") or []) if m.get("id")],
                "context_length": s.get("context_length"),
                "pricing": s.get("pricing"),
                "prior_absent_at": s.get("prior_absent_at"),
                "is_removal": bool(s.get("is_removal")),
                "is_metadata_diff": bool(s.get("is_metadata_diff")),
                "is_benchmark": bool(s.get("is_benchmark")),
                "sources": srcs,
                "metadata_changes": s.get("metadata_changes") or [],
                "evidence_diffs": s.get("evidence_diffs") or [],
            },
        })
    return {
        "version": "https://jsonfeed.org/version/1.1",
        "title": "Stats Wire Model Tracker",
        "home_page_url": f"{site_url}/",
        "feed_url": f"{site_url}/feed.json",
        "description": "Live AI model leaks, releases, open-weight drops, removals & spec diffs tracked by @StatsWire",
        "authors": [{"name": "@StatsWire", "url": "https://x.com/StatsWire"}],
        "_generated_at": updated_iso,
        "items": items,
    }


def write_syndication_feeds(
    feed_payload: Dict[str, Any],
    docs_dir: pathlib.Path,
    site_url: str = "",
) -> Dict[str, Any]:
    """
    Generate static Atom 1.0 (docs/feed.xml), JSON Feed 1.1 (docs/feed.json),
    per-lab Atom feeds (docs/feeds/<provider>.xml), and docs/feeds/index.json.
    """
    owner = str(feed_payload.get("github_user") or "statswire").strip()
    repo_name = (os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse").split("/")[-1] or "modelpulse").strip()
    base_url = site_url.rstrip("/") or f"https://{owner}.github.io/{repo_name}"
    updated_iso = _normalize_iso(
        str(feed_payload.get("scan_completed_at") or feed_payload.get("generated_at") or ""),
        datetime.now(timezone.utc).isoformat(),
    )
    all_stories = feed_payload.get("stories") or []
    selected = [
        s for s in all_stories
        if isinstance(s, dict)
        and (s.get("kind") != "registry" or s.get("is_removal") or s.get("is_metadata_diff"))
    ]
    selected.sort(
        key=lambda s: (str(s.get("updated_at") or s.get("detected_at") or ""), str(s.get("detected_at") or "")),
        reverse=True,
    )
    global_items = selected[:100]

    atom_xml = _render_atom_xml(
        title="Stats Wire Model Tracker",
        subtitle="Live AI model leaks, releases, open-weight drops, removals & spec diffs",
        self_url=f"{base_url}/feed.xml",
        home_url=f"{base_url}/",
        updated_iso=updated_iso,
        stories=global_items,
        site_url=base_url,
    )
    _atomic_write_text(docs_dir / "feed.xml", atom_xml)

    json_feed = _render_json_feed(base_url, updated_iso, global_items)
    _atomic_write_text(docs_dir / "feed.json", json.dumps(json_feed, indent=2, ensure_ascii=False) + "\n")

    by_provider: Dict[str, List[Dict[str, Any]]] = {}
    prov_names: Dict[str, str] = {}
    for s in selected:
        raw_slug = str(s.get("provider_slug") or "other").lower().strip()
        slug = _SAFE_SLUG_RE.sub("", raw_slug) or "other"
        by_provider.setdefault(slug, []).append(s)
        if slug not in prov_names and s.get("provider_name"):
            prov_names[slug] = str(s["provider_name"])

    providers_index: List[Dict[str, Any]] = []
    feeds_dir = docs_dir / "feeds"
    feeds_dir.mkdir(parents=True, exist_ok=True)
    for slug, items in sorted(by_provider.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        pname = prov_names.get(slug, slug.title())
        per_xml = _render_atom_xml(
            title=f"Stats Wire Model Tracker — {pname}",
            subtitle=f"Live AI model intelligence for {pname}",
            self_url=f"{base_url}/feeds/{slug}.xml",
            home_url=f"{base_url}/",
            updated_iso=updated_iso,
            stories=items[:50],
            site_url=base_url,
        )
        _atomic_write_text(feeds_dir / f"{slug}.xml", per_xml)
        providers_index.append({
            "slug": slug,
            "name": pname,
            "count": len(items),
            "atom": f"feeds/{slug}.xml",
        })

    index_payload = {
        "generated_at": updated_iso,
        "global": {
            "atom": "feed.xml",
            "json": "feed.json",
            "count": len(global_items),
        },
        "providers": providers_index,
    }
    _atomic_write_text(feeds_dir / "index.json", json.dumps(index_payload, indent=2, ensure_ascii=False) + "\n")
    return index_payload
