"""Evidence-based ACP Discovery lifecycle analysis and identifier classification.

Separates genuine model identifiers and named-family Teamfood variants from
generic internal -tf experiment slots, demo/benchmark aliases, quota fixtures,
unrelated protobuf enums (e.g. GoogleHomeProto BACKEND_TYPE_TEAMFOOD), and
legacy slash commands (e.g. /browser-vision).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
import statistics
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Known public release dates (YYYY-MM-DD) verified from official announcements.
# Each entry maps a canonical family slug -> (official_release_date, preview_date_or_None, provider).
KNOWN_PUBLIC_RELEASES: Dict[str, Tuple[str, Optional[str], str]] = {
    "gemini-2.5-flash": ("2025-06-17", "2025-04-17", "google"),
    "gemini-2.5-flash-lite": ("2025-07-22", "2025-06-17", "google"),
    "gemini-2.5-pro": ("2025-06-17", "2025-03-25", "google"),
    "gemini-3-flash": ("2026-01-20", None, "google"),
    "gemini-3-pro": ("2025-11-18", None, "google"),
    "gemini-3.1-flash-lite": ("2026-03-03", None, "google"),
    "gemini-3.1-pro": ("2026-02-19", None, "google"),
    "gemini-3.5-flash": ("2026-05-19", None, "google"),
    "gemini-3.5-pro": ("2026-05-19", None, "google"),
    "gemini-3.6-flash": ("2026-07-15", None, "google"),
    "gemini-3.7-flash": ("2026-08-12", None, "google"),
    "gemini-3.8-flash": ("2026-09-02", None, "google"),
    "gemini-4-argon": ("2026-10-13", "2026-09-30", "google"),
    "gemini-4-carbon": ("2026-11-10", None, "google"),
    "gemini-4-hydrogen": ("2026-11-12", None, "google"),
    "gemini-4-neon": ("2026-11-18", None, "google"),
    "gemini-nano-banana-2.1": ("2026-09-10", None, "google"),
    "gemini-nano-banana-3": ("2026-12-08", None, "google"),
    "claude-fable-5.1": ("2026-09-01", None, "anthropic"),
    "claude-opus-5": ("2026-07-28", None, "anthropic"),
    "claude-opus-5.5": ("2026-09-22", None, "anthropic"),
    "claude-sonnet-5": ("2026-07-28", None, "anthropic"),
    "claude-sonnet-5.5": ("2026-09-28", None, "anthropic"),
    "gpt-5": ("2025-08-07", None, "openai"),
    "gpt-5.2": ("2025-12-11", None, "openai"),
    "gpt-5.4": ("2026-03-05", None, "openai"),
    "gpt-oss-120b": ("2025-08-05", None, "openai"),
    "lyria-3": ("2026-08-18", None, "google"),
    "lyria-3.5": ("2026-10-28", None, "google"),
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
_INTERNAL_TF_SLOT_RE = re.compile(
    r"(?:^le-\d+|^barium-|^ajax-|^abc-hillclimbing|^gdm-safety|^cswise|^driftclaw|^whitewater|^snowball|^gemini-v4s-|^code-rev|^model-builder|rotating tf)",
    re.IGNORECASE,
)


def classify_identifier(raw_id: str, enum_name: str = "") -> str:
    """Classify a raw Discovery / binary identifier into an evidence-based category.

    Returns one of:
      - 'quota_fixture'         (non-model: Antigravity /usage quota bucket or mock)
      - 'unrelated_proto'       (non-model: transitive GoogleHomeProto/Clearcut enum)
      - 'legacy_command'        (non-model: slash command like /browser-vision)
      - 'internal_tf_slot'      (generic internal -tf / experiment slot)
      - 'benchmark_or_demo'     (internal demo, latency benchmark, or safety probe)
      - 'router_or_alias'       (dropdown alias, router, or Best-of-N eval arm)
      - 'named_dogfood_variant' (named model family with explicit dogfood tag)
      - 'named_teamfood_variant'(named model family with explicit teamfood / -tf tag)
      - 'production_model'      (named model family production / tier identifier)
      - 'experimental_codename' (unrecognized codename or experimental placeholder)
    """
    s = (raw_id or "").strip()
    if not s:
        return "experimental_codename"
    if _QUOTA_FIXTURE_RE.search(s):
        return "quota_fixture"
    if _UNRELATED_PROTO_RE.search(s) or _UNRELATED_PROTO_RE.search(enum_name or ""):
        return "unrelated_proto"
    if _LEGACY_CMD_RE.search(s):
        return "legacy_command"
    if _INTERNAL_TF_SLOT_RE.search(s):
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
    if "gemini-nano-banana-3" in low:
        return "gemini-nano-banana-3"
    if "gemini-nano-banana-2.1" in low:
        return "gemini-nano-banana-2.1"
    for pat, fam in (
        (r"gemini-3\.8-flash", "gemini-3.8-flash"),
        (r"gemini-3\.7-flash", "gemini-3.7-flash"),
        (r"gemini-3\.6-flash", "gemini-3.6-flash"),
        (r"gemini-3\.5-flash", "gemini-3.5-flash"),
        (r"gemini-3\.5-pro", "gemini-3.5-pro"),
        (r"gemini-3\.1-flash-lite", "gemini-3.1-flash-lite"),
        (r"gemini-3\.1-pro", "gemini-3.1-pro"),
        (r"gemini-3-flash", "gemini-3-flash"),
        (r"gemini-3-pro", "gemini-3-pro"),
        (r"gemini-2\.5-flash-lite", "gemini-2.5-flash-lite"),
        (r"gemini-2\.5-flash", "gemini-2.5-flash"),
        (r"gemini-2\.5-pro", "gemini-2.5-pro"),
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


def compute_lifecycle_metrics(records: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculate precision, false-positive rate, and median lead times from lifecycle records."""
    rows = list(records)

    def _summarize(subset: List[Dict[str, Any]]) -> Dict[str, Any]:
        total = len(subset)
        became_public = [r for r in subset if r.get("became_public_model")]
        pre_release = [
            r for r in became_public
            if isinstance(r.get("lead_time_days"), (int, float)) and r["lead_time_days"] > 0
        ]
        post_release = [
            r for r in became_public
            if isinstance(r.get("lead_time_days"), (int, float)) and r["lead_time_days"] <= 0
        ]
        non_public = [r for r in subset if not r.get("became_public_model")]
        pre_leads = sorted(float(r["lead_time_days"]) for r in pre_release)
        all_leads = sorted(
            float(r["lead_time_days"])
            for r in became_public
            if isinstance(r.get("lead_time_days"), (int, float))
        )
        return {
            "total_identifiers": total,
            "became_public_count": len(became_public),
            "non_public_count": len(non_public),
            "public_model_precision": round(len(became_public) / total, 4) if total else 0.0,
            "non_public_false_positive_rate": round(len(non_public) / total, 4) if total else 0.0,
            "pre_release_lead_count": len(pre_release),
            "post_release_lag_count": len(post_release),
            "pre_release_predictive_precision": round(len(pre_release) / total, 4) if total else 0.0,
            "median_pre_release_lead_days": round(statistics.median(pre_leads), 2) if pre_leads else None,
            "mean_pre_release_lead_days": round(sum(pre_leads) / len(pre_leads), 2) if pre_leads else None,
            "median_all_lead_days": round(statistics.median(all_leads), 2) if all_leads else None,
        }

    by_class: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_class.setdefault(str(r.get("variant_class") or "unknown"), []).append(r)

    newly_introduced = [r for r in rows if not r.get("present_in_earliest_baseline")]
    return {
        "all_identifiers": _summarize(rows),
        "newly_introduced_post_v1_2_0": _summarize(newly_introduced),
        "by_variant_class": {k: _summarize(v) for k, v in sorted(by_class.items())},
        "newly_introduced_by_variant_class": {
            k: _summarize([r for r in v if not r.get("present_in_earliest_baseline")])
            for k, v in sorted(by_class.items())
        },
    }
