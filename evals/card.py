"""
Retina 1200x760 dark-mode @StatsWire PNG card renderers for Day-0 Canary Evals & Checkpoint Drift.
"""

from __future__ import annotations

import io
from typing import Any, Dict, List, Optional

from tracker.card_renderer import (
    _MONO_BOLD_FONTS,
    _SANS_BOLD_FONTS,
    _SANS_REG_FONTS,
    _draw_pill,
    _draw_vcenter_text,
    _fmt_hhmm_utc,
    _fmt_utc_compact,
    _load_font,
    _make_sw_square,
    _truncate,
)

try:
    from PIL import Image, ImageDraw
except Exception:
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]

CAT_LABELS = {
    "agentic": "Agentic Tooling",
    "coding": "Hard Coding",
    "constraints": "Strict Constraints",
    "visual_svg": "Visual / SVG",
}


def render_eval_card_png(runs: List[Dict[str, Any]], title: str = "StatsWire Day-0 Canary Eval") -> Optional[bytes]:
    """Render a crisp 1200x760 dark-mode Discord comparison card for 1-4 evaluated models."""
    if Image is None or ImageDraw is None or not runs:
        return None

    shown = sorted(runs, key=lambda r: -float(r.get("score_pct") or 0.0))[:4]
    W = 1200
    H = max(440, min(760, 268 + len(shown) * 124))
    BG_OUTER = (26, 27, 30)
    BG_EMBED = (35, 36, 40)
    BD_EMBED = (49, 51, 56)
    BG_BAR = (24, 25, 28)
    LINK_BLUE = (122, 162, 247)
    DISCORD_BLURPLE = (88, 101, 242)
    ACCENT = (56, 189, 248)  # Sky-400 eval accent

    f_bot = _load_font(_SANS_BOLD_FONTS, 28)
    f_app = _load_font(_SANS_BOLD_FONTS, 17)
    f_time = _load_font(_SANS_REG_FONTS, 21)
    f_title = _load_font(_SANS_BOLD_FONTS, 34)
    f_sub = _load_font(_SANS_REG_FONTS, 20)
    f_model = _load_font(_SANS_BOLD_FONTS, 24)
    f_score = _load_font(_MONO_BOLD_FONTS, 22)
    f_meta = _load_font(_SANS_REG_FONTS, 18)
    f_cat = _load_font(_SANS_BOLD_FONTS, 16)
    f_foot = _load_font(_SANS_BOLD_FONTS, 22)

    iso_ts = str(runs[0].get("timestamp") or "")
    ts_short = _fmt_hhmm_utc(iso_ts)
    ts_full = _fmt_utc_compact(iso_ts)

    outer_pad_x, outer_pad_y = 36, 28
    avatar_sz = 58
    embed_x0 = outer_pad_x + avatar_sz + 18
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 72
    embed_y1 = H - outer_pad_y
    inner_lx = embed_x0 + 36
    inner_rx = embed_x1 - 32
    footer_h = 62
    y_footer = embed_y1 - footer_h

    base = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(base)

    avatar = _make_sw_square(avatar_sz, circular=True)
    base.paste(avatar, (outer_pad_x, outer_pad_y), avatar)

    hx, hy = embed_x0, outer_pad_y + 18
    hx += _draw_vcenter_text(draw, hx, hy, "Stats Wire Model Tracker", f_bot, (242, 243, 245)) + 12
    w_app, _ = _draw_pill(draw, hx, hy - 14, "APP", f_app, text_fill=(255, 255, 255), bg_fill=DISCORD_BLURPLE, pad_x=9, radius=6, fixed_h=28)
    hx += w_app + 12
    _draw_vcenter_text(draw, hx, hy, ts_short, f_time, (148, 155, 164))

    sub_y = outer_pad_y + 48
    w_tag, _ = _draw_pill(draw, embed_x0, sub_y - 12, "@CanaryEval", f_time, text_fill=(125, 211, 252), bg_fill=(18, 42, 58), pad_x=10, radius=6, fixed_h=28)
    _draw_vcenter_text(draw, embed_x0 + w_tag + 10, sub_y + 2, f"—  {ts_full}  ·  24 Deterministic Tasks", f_sub, (181, 186, 193))

    draw.rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2)
    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255)
    stripe = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe).rectangle([embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*ACCENT, 255))
    stripe.putalpha(Image.composite(stripe.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe).convert("RGB")
    draw = ImageDraw.Draw(base)

    draw.text((inner_lx, embed_y0 + 22), _truncate(title, f_title, inner_rx - inner_lx, draw), font=f_title, fill=(242, 243, 245))

    y_cur = embed_y0 + 82
    block_h = min(124, (y_footer - y_cur - 12) // max(1, len(shown)))
    bar_colors = [(56, 189, 248), (167, 139, 250), (52, 211, 153), (251, 191, 36)]

    for idx, run in enumerate(shown):
        if idx > 0:
            draw.line([(inner_lx, y_cur - 6), (inner_rx, y_cur - 6)], fill=(48, 50, 56), width=1)
        m_name = str(run.get("model") or "unknown")
        score_pct = float(run.get("score_pct") or 0.0)
        passed = int(run.get("passed") or 0)
        total = int(run.get("total") or 24)
        lat_ms = float(run.get("median_latency_ms") or 0.0)
        cps = float(run.get("cost_per_solved_usd") or 0.0)

        col = bar_colors[idx % len(bar_colors)]
        draw.text((inner_lx, y_cur + 4), _truncate(f"#{idx+1}  {m_name}", f_model, 540, draw), font=f_model, fill=(255, 255, 255))
        score_s = f"{score_pct:.1f}% ({passed}/{total})"
        sw_p = int(draw.textlength(score_s, font=f_score) + 22)
        _draw_pill(draw, inner_rx - sw_p, y_cur + 2, score_s, f_score, text_fill=(255, 255, 255), bg_fill=BG_BAR, border_fill=col, pad_x=11, radius=8, fixed_h=34)

        meta_s = f"Median latency: {lat_ms:.0f} ms   ·   Cost/solved: ${cps:.4f}"
        draw.text((inner_lx, y_cur + 38), meta_s, font=f_meta, fill=(156, 163, 175))

        # 4 category mini-bars
        cats = run.get("categories") or {}
        cat_keys = ["agentic", "coding", "constraints", "visual_svg"]
        gap = 14
        cw = ((inner_rx - inner_lx) - gap * 3) // 4
        bar_y = y_cur + 68
        for ci, ck in enumerate(cat_keys):
            cx = inner_lx + ci * (cw + gap)
            cval = float((cats.get(ck) or {}).get("score_pct") or 0.0)
            draw.text((cx, bar_y), f"{CAT_LABELS[ck]}: {cval:.0f}%", font=f_cat, fill=(203, 213, 225))
            draw.rounded_rectangle([cx, bar_y + 22, cx + cw, bar_y + 32], radius=4, fill=BG_BAR)
            fill_w = max(6, int(cw * max(0.0, min(100.0, cval)) / 100.0)) if cval > 0 else 0
            if fill_w:
                draw.rounded_rectangle([cx, bar_y + 22, cx + fill_w, bar_y + 32], radius=4, fill=col)

        y_cur += block_h

    draw.line([(inner_lx, y_footer), (inner_rx, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(32, circular=True)
    fy_c = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy_c - 16), sw)
    fx = inner_lx + 42
    fx += _draw_vcenter_text(draw, fx, fy_c, "Evaluated by ", f_foot, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, "@StatsWire", f_foot, LINK_BLUE)
    _draw_vcenter_text(draw, fx, fy_c, " on X  ·  Zero-Judge Deterministic Canary Suite", f_foot, (181, 186, 193))

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def render_drift_card_png(drift: Dict[str, Any]) -> Optional[bytes]:
    """Render a crisp 1200x520 Silent Checkpoint Drift Alert PNG card."""
    if Image is None or ImageDraw is None or not drift:
        return None

    W, H = 1200, 520
    BG_OUTER = (26, 27, 30)
    BG_EMBED = (35, 36, 40)
    BD_EMBED = (49, 51, 56)
    LINK_BLUE = (122, 162, 247)
    DISCORD_BLURPLE = (88, 101, 242)
    is_reg = bool(drift.get("regressions")) or float(drift.get("score_delta_pct") or 0.0) < 0
    ACCENT = (248, 113, 113) if is_reg else (74, 222, 128)

    f_bot = _load_font(_SANS_BOLD_FONTS, 28)
    f_app = _load_font(_SANS_BOLD_FONTS, 17)
    f_time = _load_font(_SANS_REG_FONTS, 21)
    f_title = _load_font(_SANS_BOLD_FONTS, 36)
    f_sub = _load_font(_SANS_REG_FONTS, 21)
    f_row = _load_font(_SANS_BOLD_FONTS, 24)
    f_mono = _load_font(_MONO_BOLD_FONTS, 22)
    f_foot = _load_font(_SANS_BOLD_FONTS, 22)

    iso_ts = str(drift.get("latest_timestamp") or "")
    ts_short = _fmt_hhmm_utc(iso_ts)
    ts_full = _fmt_utc_compact(iso_ts)

    outer_pad_x, outer_pad_y = 36, 28
    avatar_sz = 58
    embed_x0 = outer_pad_x + avatar_sz + 18
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 72
    embed_y1 = H - outer_pad_y
    inner_lx = embed_x0 + 36
    inner_rx = embed_x1 - 32
    footer_h = 62
    y_footer = embed_y1 - footer_h

    base = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(base)
    avatar = _make_sw_square(avatar_sz, circular=True)
    base.paste(avatar, (outer_pad_x, outer_pad_y), avatar)

    hx, hy = embed_x0, outer_pad_y + 18
    hx += _draw_vcenter_text(draw, hx, hy, "Stats Wire Model Tracker", f_bot, (242, 243, 245)) + 12
    w_app, _ = _draw_pill(draw, hx, hy - 14, "APP", f_app, text_fill=(255, 255, 255), bg_fill=DISCORD_BLURPLE, pad_x=9, radius=6, fixed_h=28)
    hx += w_app + 12
    _draw_vcenter_text(draw, hx, hy, ts_short, f_time, (148, 155, 164))

    sub_y = outer_pad_y + 48
    w_tag, _ = _draw_pill(draw, embed_x0, sub_y - 12, "@CheckpointDrift", f_time, text_fill=ACCENT, bg_fill=(52, 24, 28) if is_reg else (18, 46, 30), pad_x=10, radius=6, fixed_h=28)
    _draw_vcenter_text(draw, embed_x0 + w_tag + 10, sub_y + 2, f"—  {ts_full}", f_sub, (181, 186, 193))

    draw.rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2)
    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255)
    stripe = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe).rectangle([embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*ACCENT, 255))
    stripe.putalpha(Image.composite(stripe.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe).convert("RGB")
    draw = ImageDraw.Draw(base)

    model_name = str(drift.get("model") or "unknown")
    draw.text((inner_lx, embed_y0 + 24), _truncate(f"Silent Checkpoint Drift · {model_name}", f_title, inner_rx - inner_lx, draw), font=f_title, fill=(242, 243, 245))

    b_sc = float(drift.get("baseline_score_pct") or 0.0)
    l_sc = float(drift.get("latest_score_pct") or 0.0)
    d_sc = float(drift.get("score_delta_pct") or 0.0)
    lat_d = float(drift.get("latency_delta_pct") or 0.0)
    verb_d = float(drift.get("verbosity_delta_pct") or 0.0)
    regs = drift.get("regressions") or []
    imps = drift.get("improvements") or []

    y = embed_y0 + 96
    draw.text((inner_lx, y), f"Score:  {b_sc:.1f}%  ->  {l_sc:.1f}%  ({d_sc:+.1f} pts)", font=f_row, fill=ACCENT)
    y += 48
    draw.text((inner_lx, y), f"Task Flips:  +{len(imps)} PASS   /   -{len(regs)} FAIL", font=f_row, fill=(229, 231, 235))
    y += 46
    draw.text((inner_lx, y), f"Latency Shift: {lat_d:+.1f}%   ·   Verbosity Shift: {verb_d:+.1f}%", font=f_mono, fill=(156, 163, 175))
    y += 44
    if regs:
        draw.text((inner_lx, y), _truncate("Regressed: " + ", ".join(regs), f_sub, inner_rx - inner_lx, draw), font=f_sub, fill=(248, 113, 113))
    elif imps:
        draw.text((inner_lx, y), _truncate("Improved: " + ", ".join(imps), f_sub, inner_rx - inner_lx, draw), font=f_sub, fill=(74, 222, 128))

    draw.line([(inner_lx, y_footer), (inner_rx, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(32, circular=True)
    fy_c = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy_c - 16), sw)
    fx = inner_lx + 42
    fx += _draw_vcenter_text(draw, fx, fy_c, "Detected by ", f_foot, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, "@StatsWire", f_foot, LINK_BLUE)
    _draw_vcenter_text(draw, fx, fy_c, " Canary Drift Monitor", f_foot, (181, 186, 193))

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()
