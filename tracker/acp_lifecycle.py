"""Evidence-based ACP Discovery lifecycle analysis and identifier classification.

Separates genuine model identifiers and named-family Teamfood variants from
internal-only operational/eval identifiers, unresolved codenames, quota fixtures,
unrelated protobuf enums (e.g. GoogleHomeProto BACKEND_TYPE_TEAMFOOD), and
legacy slash commands (e.g. /browser-vision).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
import statistics
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Official public release dates (YYYY-MM-DD) verified against primary vendor changelogs:
#   Google:    https://aistudio.google.com/docs/changelog.md
#   Anthropic: official claude.com / anthropic.com announcements
#   OpenAI:    official openai.com model announcements
# Tuple: (official_ga_or_launch_date, official_preview_date_or_None, provider, primary_source)
KNOWN_PUBLIC_RELEASES: Dict[str, Tuple[str, Optional[str], str, str]] = {
    "gemini-2.5-flash": ("2025-06-17", "2025-04-17", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-2.5-flash-lite": ("2025-07-22", "2025-06-17", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-2.5-pro": ("2025-06-17", "2025-03-25", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3-flash": ("2026-01-20", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3-pro": ("2025-11-18", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.1-flash-lite": ("2026-05-07", "2026-03-03", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.1-pro": ("2026-02-19", "2026-02-19", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.5-flash": ("2026-05-19", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.5-flash-lite": ("2026-07-21", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.5-pro": ("2026-05-19", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.6-flash": ("2026-07-21", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.7-flash": ("2026-08-13", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-3.8-flash": ("2026-09-02", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-4-argon": ("2026-10-13", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-4-carbon": ("2026-11-10", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-4-hydrogen": ("2026-11-12", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-4-neon": ("2026-11-18", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-4-live": ("2026-12-02", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-nano-banana-2.1": ("2026-10-06", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-nano-banana-3": ("2026-12-08", None, "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-omni-1.1-flash": ("2026-08-27", "2026-06-30", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-robotics-er-1.6": ("2026-04-14", "2026-04-14", "google", "aistudio.google.com/docs/changelog.md"),
    "gemini-robotics-er-2": ("2026-07-30", "2026-07-30", "google", "aistudio.google.com/docs/changelog.md"),
    "lyria-3": ("2026-03-25", "2026-03-25", "google", "aistudio.google.com/docs/changelog.md"),
    "lyria-3.5": ("2026-09-03", None, "google", "aistudio.google.com/docs/changelog.md"),
    "claude-fable-5.1": ("2026-09-01", None, "anthropic", "claude.com"),
    "claude-opus-5": ("2026-07-28", None, "anthropic", "anthropic.com"),
    "claude-opus-5.5": ("2026-09-22", None, "anthropic", "anthropic.com"),
    "claude-sonnet-5": ("2026-07-28", None, "anthropic", "anthropic.com"),
    "claude-sonnet-5.5": ("2026-09-28", None, "anthropic", "claude.com"),
    "gpt-5": ("2025-08-07", None, "openai", "openai.com"),
    "gpt-5.2": ("2025-12-11", None, "openai", "openai.com"),
    "gpt-5.4": ("2026-03-05", None, "openai", "openai.com"),
    "gpt-oss-120b": ("2025-08-05", None, "openai", "openai.com"),
}

_NAMED_FAMILY_RE = re.compile(
    r"^(?:"
    r"gemini-(?:[2-5](?:\.[0-9]+)?|nano-banana-[0-9.]+|omni(?:-[0-9.]+)?|robotics-er-[0-9.]+)"
    r"|claude-(?:opus|sonnet|haiku|fable|mythos)-[0-9.]+"
    r"|(?:opus|sonnet|haiku|fable|mythos)-[0-9.]+"
    r"|gpt-(?:[4-7](?:\.[0-9]+)?|oss-[0-9]+b)"
    r"|grok-[3-6](?:\.[0-9]+)?"
    r"|lyria-[0-9.]+"
    r"|veo-[0-9.]+"
    r"|imagen-[0-9.]+"
    r"|carbon-g-"
    r"|argon-sum$"
    r")",
    re.IGNORECASE,
)

_QUOTA_FIXTURE_RE = re.compile(
    r"(?:^gemini-google-teamfood|-wtu(?:[-_]|$)|^3p-wtu|^gemini-(?:5h|weekly)$|mock model quota)",
    re.IGNORECASE,
)
_UNRELATED_PROTO_RE = re.compile(
    r"^(?:BACKEND_TYPE_(?:TEAMFOOD|DOGFOOD|ENG|PRODUCTION|UNKNOWN)|GOOGLER_DOGFOOD_TIER|MEMENTO_TEAMFOOD)",
    re.IGNORECASE,
)
_LEGACY_CMD_RE = re.compile(
    r"(?:^/?browser-vision$|^\[teamfood\]\s+invoke a browser)",
    re.IGNORECASE,
)
_TEAMFOOD_MARKER_RE = re.compile(r"(?:teamfood|(?:^|[-_\s])tf(?:[-_\s0-9]|$))", re.IGNORECASE)
_DOGFOOD_MARKER_RE = re.compile(r"(?:dogfood|fishfood|droidfood)", re.IGNORECASE)
_DEMO_BENCH_RE = re.compile(
    r"(?:^agy-(?:safety-)?demo|latency-benchmark|math-discovery|cyber-permissive|overeager|security-prompt|disabled$|^custom-gateway-dynamic|^lsp-slot)",
    re.IGNORECASE,
)
_ROUTER_ALIAS_RE = re.compile(
    r"(?:router$|coordinator$|orchestrator|dropdown|legacy reroute|launch-candidate|flash-next|next-v2|bon-le$|wtu-dropdown)",
    re.IGNORECASE,
)
# Explicitly operational / evaluation slots (never standalone consumer model names)
_OPERATIONAL_TF_SLOT_RE = re.compile(
    r"(?:^le-\d+|^gdm-safety|^gemini-v4s-|^code-rev|^model-builder|^abc-hillclimbing|rotating tf)",
    re.IGNORECASE,
)
# Named project codenames whose public mapping is unresolved (must NOT be labeled confirmed false positives)
_UNRESOLVED_CODENAME_TF_RE = re.compile(
    r"(?:^barium-|^ajax-|^cswise|^driftclaw|^whitewater|^snowball)",
    re.IGNORECASE,
)


def classify_identifier(raw_id: str, enum_name: str = "") -> str:
    """Classify a raw Discovery / binary identifier into an evidence-based category."""
    s = (raw_id or "").strip()
    if not s:
        return "experimental_codename"
    if _QUOTA_FIXTURE_RE.search(s):
        return "quota_fixture"
    if _UNRELATED_PROTO_RE.search(s) or _UNRELATED_PROTO_RE.search(enum_name or ""):
        return "unrelated_proto"
    if _LEGACY_CMD_RE.search(s):
        return "legacy_command"
    if _OPERATIONAL_TF_SLOT_RE.search(s) or _UNRESOLVED_CODENAME_TF_RE.search(s):
        return "internal_tf_slot"
    if _DEMO_BENCH_RE.search(s):
        return "benchmark_or_demo"
    if _ROUTER_ALIAS_RE.search(s):
        return "router_or_alias"

    is_named = bool(_NAMED_FAMILY_RE.search(s))
    if is_named:
        if _DOGFOOD_MARKER_RE.search(s):
            return "named_dogfood_variant"
        if _TEAMFOOD_MARKER_RE.search(s):
            return "named_teamfood_variant"
        return "production_model"

    if _TEAMFOOD_MARKER_RE.search(s):
        return "internal_tf_slot"
    return "experimental_codename"


def determine_outcome(
    raw_id: str,
    variant_class: str,
    canonical_family: Optional[str],
    was_removed_in_discovery: bool = False,
) -> str:
    """Assign a mutually exclusive lifecycle outcome:
      - 'released':           mapped to a verified publicly released model family
      - 'internal_only':      explicitly non-product operational/eval/demo/router/fixture/proto ID
      - 'removed_unreleased': removed from Discovery JSON without an established public release
      - 'unresolved':         unmapped codename/experimental ID (NOT counted as confirmed false positive)
    """
    if canonical_family and canonical_family in KNOWN_PUBLIC_RELEASES and variant_class in (
        "production_model",
        "named_teamfood_variant",
        "named_dogfood_variant",
    ):
        return "released"
    if variant_class in ("quota_fixture", "unrelated_proto", "legacy_command", "benchmark_or_demo", "router_or_alias"):
        if was_removed_in_discovery and "launch-candidate" in (raw_id or "").lower():
            return "removed_unreleased"
        return "internal_only"
    if _OPERATIONAL_TF_SLOT_RE.search(raw_id or ""):
        return "internal_only"
    if was_removed_in_discovery:
        return "removed_unreleased"
    return "unresolved"


def canonical_family_for_id(raw_id: str) -> Optional[str]:
    """Map a raw ACP identifier to its canonical released model family (if any)."""
    low = (raw_id or "").lower().strip()
    if low.startswith("carbon-g-") or "gemini-4-carbon" in low:
        return "gemini-4-carbon"
    if low == "argon-sum" or "gemini-4-argon" in low:
        return "gemini-4-argon"
    if "gemini-4-hydrogen" in low:
        return "gemini-4-hydrogen"
    if "gemini-4-neon" in low:
        return "gemini-4-neon"
    if "gemini-4-live" in low:
        return "gemini-4-live"
    if "gemini-nano-banana-3" in low:
        return "gemini-nano-banana-3"
    if "gemini-nano-banana-2.1" in low:
        return "gemini-nano-banana-2.1"
    for pat, fam in (
        (r"gemini-3\.8-flash", "gemini-3.8-flash"),
        (r"gemini-3\.7-flash", "gemini-3.7-flash"),
        (r"gemini-3\.6-flash", "gemini-3.6-flash"),
        (r"gemini-3\.5-flash-lite", "gemini-3.5-flash-lite"),
        (r"gemini-3\.5-flash", "gemini-3.5-flash"),
        (r"gemini-3\.5-pro", "gemini-3.5-pro"),
        (r"gemini-3\.1-flash-lite", "gemini-3.1-flash-lite"),
        (r"gemini-3\.1-pro", "gemini-3.1-pro"),
        (r"gemini-3-flash", "gemini-3-flash"),
        (r"gemini-3-pro", "gemini-3-pro"),
        (r"gemini-2\.5-flash-lite", "gemini-2.5-flash-lite"),
        (r"gemini-2\.5-flash", "gemini-2.5-flash"),
        (r"gemini-2\.5-pro", "gemini-2.5-pro"),
        (r"gemini-omni-1\.1-flash|gemini-omni-flash", "gemini-omni-1.1-flash"),
        (r"gemini-robotics-er-2", "gemini-robotics-er-2"),
        (r"gemini-robotics-er-1\.6", "gemini-robotics-er-1.6"),
        (r"(?:claude-)?opus-5[.-]5", "claude-opus-5.5"),
        (r"(?:claude-)?sonnet-5[.-]5", "claude-sonnet-5.5"),
        (r"(?:claude-)?opus-5(?!\d|[.-]5)", "claude-opus-5"),
        (r"(?:claude-)?sonnet-5(?!\d|[.-]5)", "claude-sonnet-5"),
        (r"(?:claude-)?fable-5\.1", "claude-fable-5.1"),
        (r"lyria-3\.5", "lyria-3.5"),
        (r"lyria-3(?!\.5)", "lyria-3"),
        (r"gpt-oss-120b", "gpt-oss-120b"),
        (r"gpt-5\.4", "gpt-5.4"),
        (r"gpt-5\.2", "gpt-5.2"),
    ):
        if re.search(pat, low):
            return fam
    return None


def signal_priority_for_class(variant_class: str) -> str:
    """Return evidence-based alert priority tier for an identifier class."""
    if variant_class in ("production_model", "named_teamfood_variant"):
        return "high"
    if variant_class in ("named_dogfood_variant", "experimental_codename"):
        return "medium"
    if variant_class in ("router_or_alias", "benchmark_or_demo", "internal_tf_slot"):
        return "low"
    return "exclude"


def _parse_iso(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def compute_lead_time_days(first_seen_iso: str, release_date_ymd: Optional[str]) -> Optional[float]:
    """Positive = detected BEFORE official release; negative = detected AFTER release."""
    if not first_seen_iso or not release_date_ymd:
        return None
    d_seen = _parse_iso(first_seen_iso)
    d_rel = _parse_iso(f"{release_date_ymd}T00:00:00+00:00")
    if not d_seen or not d_rel:
        return None
    return round((d_rel - d_seen).total_seconds() / 86400.0, 2)


def _group_independent_family_key(record: Dict[str, Any]) -> str:
    """Collapse sibling tier/experiment variants into one independent family/codename unit."""
    if record.get("canonical_family"):
        return f"family:{record['canonical_family']}"
    rid = str(record.get("id") or "").lower().strip()
    m = re.match(r"^(barium|ajax|driftclaw|whitewater|snowball|cswise|abc-hillclimbing|gdm-safety|agy-demo|agy-safety-demo|le-\d+|gemini-v4s-[a-z-]+|gemini-launch-candidate|gemini-flash-next)", rid)
    if m:
        return f"codename:{m.group(1)}"
    return f"id:{rid}"


def compute_lifecycle_metrics(records: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculate identifier-level AND independent family-level precision without counting unresolved IDs as confirmed false positives."""
    rows = list(records)

    def _summarize_ids(subset: List[Dict[str, Any]]) -> Dict[str, Any]:
        total = len(subset)
        released = [r for r in subset if r.get("outcome") == "released" or (r.get("outcome") is None and r.get("became_public_model"))]
        internal_only = [r for r in subset if r.get("outcome") == "internal_only"]
        removed_unrel = [r for r in subset if r.get("outcome") == "removed_unreleased"]
        unresolved = [r for r in subset if r.get("outcome") == "unresolved"]
        confirmed_non_public = len(internal_only) + len(removed_unrel)
        resolved_total = len(released) + confirmed_non_public

        pre_release = [r for r in released if isinstance(r.get("lead_time_days"), (int, float)) and r["lead_time_days"] > 0]
        post_release = [r for r in released if isinstance(r.get("lead_time_days"), (int, float)) and r["lead_time_days"] <= 0]
        pre_leads = sorted(float(r["lead_time_days"]) for r in pre_release)
        all_leads = sorted(float(r["lead_time_days"]) for r in released if isinstance(r.get("lead_time_days"), (int, float)))
        return {
            "total_identifiers": total,
            "outcomes": {
                "released": len(released),
                "internal_only": len(internal_only),
                "removed_unreleased": len(removed_unrel),
                "unresolved": len(unresolved),
            },
            "resolved_total": resolved_total,
            "resolved_public_precision": round(len(released) / resolved_total, 4) if resolved_total else None,
            "confirmed_false_positive_rate_on_resolved": round(confirmed_non_public / resolved_total, 4) if resolved_total else None,
            "public_model_precision": round(len(released) / total, 4) if total else 0.0,
            "non_public_false_positive_rate": round(confirmed_non_public / total, 4) if total else 0.0,
            "unresolved_rate": round(len(unresolved) / total, 4) if total else 0.0,
            "pre_release_lead_count": len(pre_release),
            "post_release_lag_count": len(post_release),
            "median_pre_release_lead_days": round(statistics.median(pre_leads), 2) if pre_leads else None,
            "mean_pre_release_lead_days": round(sum(pre_leads) / len(pre_leads), 2) if pre_leads else None,
            "median_all_lead_days": round(statistics.median(all_leads), 2) if all_leads else None,
        }

    def _summarize_families(subset: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Deduplicate sibling variants into independent model/codename families."""
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for r in subset:
            grouped.setdefault(_group_independent_family_key(r), []).append(r)

        fam_outcomes = {"released": 0, "internal_only": 0, "removed_unreleased": 0, "unresolved": 0}
        pre_leads: List[float] = []
        all_leads: List[float] = []
        pre_count = 0
        post_count = 0
        for grp in grouped.values():
            outs = {r.get("outcome") or ("released" if r.get("became_public_model") else "unresolved") for r in grp}
            if "released" in outs:
                fam_outcomes["released"] += 1
                # Earliest sighting across all variants in this independent family
                rel_rows = [r for r in grp if (r.get("outcome") == "released" or r.get("became_public_model")) and isinstance(r.get("lead_time_days"), (int, float))]
                if rel_rows:
                    best_lead = max(float(r["lead_time_days"]) for r in rel_rows)
                    all_leads.append(best_lead)
                    if best_lead > 0:
                        pre_count += 1
                        pre_leads.append(best_lead)
                    else:
                        post_count += 1
            elif "unresolved" in outs:
                fam_outcomes["unresolved"] += 1
            elif "removed_unreleased" in outs:
                fam_outcomes["removed_unreleased"] += 1
            else:
                fam_outcomes["internal_only"] += 1

        total_f = len(grouped)
        conf_fp = fam_outcomes["internal_only"] + fam_outcomes["removed_unreleased"]
        resolved_f = fam_outcomes["released"] + conf_fp
        pre_leads.sort()
        all_leads.sort()
        return {
            "independent_families": total_f,
            "outcomes": fam_outcomes,
            "resolved_families": resolved_f,
            "resolved_family_precision": round(fam_outcomes["released"] / resolved_f, 4) if resolved_f else None,
            "confirmed_false_positive_rate_on_resolved": round(conf_fp / resolved_f, 4) if resolved_f else None,
            "unresolved_family_rate": round(fam_outcomes["unresolved"] / total_f, 4) if total_f else 0.0,
            "pre_release_family_count": pre_count,
            "post_release_family_count": post_count,
            "median_pre_release_family_lead_days": round(statistics.median(pre_leads), 2) if pre_leads else None,
            "median_all_family_lead_days": round(statistics.median(all_leads), 2) if all_leads else None,
        }

    by_class: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_class.setdefault(str(r.get("variant_class") or "unknown"), []).append(r)

    newly_introduced = [r for r in rows if not r.get("present_in_earliest_baseline")]
    return {
        "all_identifiers": _summarize_ids(rows),
        "all_independent_families": _summarize_families(rows),
        "newly_introduced_post_v1_2_0": _summarize_ids(newly_introduced),
        "newly_introduced_independent_families": _summarize_families(newly_introduced),
        "by_variant_class": {k: _summarize_ids(v) for k, v in sorted(by_class.items())},
        "newly_introduced_by_variant_class": {
            k: _summarize_ids([r for r in v if not r.get("present_in_earliest_baseline")])
            for k, v in sorted(by_class.items())
        },
        "newly_introduced_families_by_variant_class": {
            k: _summarize_families([r for r in v if not r.get("present_in_earliest_baseline")])
            for k, v in sorted(by_class.items())
        },
    }
