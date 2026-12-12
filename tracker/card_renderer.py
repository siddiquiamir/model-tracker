"""Authentic live-drop Discord-tracker style @StatsWire PNG card renderer."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import math
import pathlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from tracker.extractor import humanize_model_id

try:
    from PIL import Image, ImageDraw, ImageFont
except Exception:  # pragma: no cover - graceful fallback when Pillow is absent
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
STATSWIRE_LOGO_PATH = REPO_ROOT / "docs" / "statswire-logo.png"
GEMINI_SPARKLE_PATH = REPO_ROOT / "docs" / "gemini-sparkle.png"
LOGOS_DIR = REPO_ROOT / "docs" / "logos"

_SANS_BOLD_FONTS = [
    r"C:\Windows\Fonts\segoeuib.ttf",
    r"C:\Windows\Fonts\arialbd.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
]
_SANS_REG_FONTS = [
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
]
_MONO_BOLD_FONTS = [
    r"C:\Windows\Fonts\consolab.ttf",
    r"C:\Windows\Fonts\consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]

# (stripe_rgb, short_monogram, display_name, mention_tag)
PROVIDER_PALETTE: Dict[str, Tuple[Tuple[int, int, int], str]] = {
    "google": ((234, 179, 8), "G"),
    "antigravity": ((66, 133, 244), "AG"),
    "openai": ((16, 185, 129), "O"),
    "anthropic": ((249, 115, 22), "A\\"),
    "xai": ((226, 232, 240), "X"),
    "meta": ((59, 130, 246), "M"),
    "deepseek": ((56, 189, 248), "DS"),
    "mistral": ((249, 115, 22), "M"),
    "qwen": ((59, 130, 246), "Q"),
    "kimi": ((99, 102, 241), "K"),
    "nvidia": ((132, 204, 22), "NV"),
    "microsoft": ((56, 189, 248), "MS"),
    "azure": ((56, 189, 248), "AZ"),
    "amazon": ((245, 158, 11), "AWS"),
    "zai": ((34, 229, 94), "Z"),
    "minimax": ((244, 63, 94), "MM"),
    "cohere": ((52, 211, 153), "CO"),
    "perplexity": ((56, 189, 248), "PX"),
    "openrouter": ((163, 230, 53), "OR"),
    "cursor": ((148, 163, 184), "CR"),
    "opencode": ((192, 132, 252), "OC"),
    "mcp": ((45, 212, 191), "MCP"),
    "opensource": ((52, 211, 153), "OS"),
    "multi": ((129, 140, 248), "AI"),
}

PROVIDER_DISPLAY: Dict[str, Tuple[str, str]] = {
    "google": ("Google", "@Google"),
    "antigravity": ("Antigravity", "@Antigravity"),
    "openai": ("OpenAI", "@OpenAI"),
    "anthropic": ("Anthropic", "@Anthropic"),
    "xai": ("xAI", "@xAI"),
    "meta": ("Meta", "@Meta"),
    "deepseek": ("DeepSeek", "@DeepSeek"),
    "mistral": ("Mistral", "@Mistral"),
    "qwen": ("Qwen", "@Qwen"),
    "kimi": ("Moonshot", "@Kimi"),
    "nvidia": ("NVIDIA", "@NVIDIA"),
    "microsoft": ("Microsoft", "@Microsoft"),
    "azure": ("Azure", "@Azure"),
    "amazon": ("Amazon", "@Amazon"),
    "zai": ("Z.ai", "@Z.ai"),
    "minimax": ("MiniMax", "@MiniMax"),
    "cohere": ("Cohere", "@Cohere"),
    "perplexity": ("Perplexity", "@Perplexity"),
    "openrouter": ("OpenRouter", "@OpenRouter"),
    "cursor": ("Cursor", "@Cursor"),
    "opencode": ("OpenCode", "@OpenCode"),
    "opensource": ("Open-Weight", "@OpenSource"),
    "multi": ("AI", "@Models"),
}

DISCORD_INVITE_SHORT = "discord.gg/UAxbnVZBTV"
DISCORD_INVITE_URL = "https://discord.gg/UAxbnVZBTV"

STAGE_PILL_STYLE: Dict[str, Tuple[str, Tuple[int, int, int], Tuple[int, int, int], Tuple[int, int, int]]] = {
    "leak": ("LEAK", (250, 204, 21), (42, 34, 14), (118, 92, 32)),
    "release": ("NEW MODEL", (74, 222, 128), (15, 36, 24), (38, 108, 66)),
    "open_weights": ("OPEN WEIGHTS", (45, 212, 191), (14, 34, 34), (36, 104, 100)),
    "registry": ("REGISTRY", (125, 211, 252), (16, 30, 46), (48, 96, 144)),
    "unverified": ("EARLY SIGNAL", (186, 196, 212), (24, 28, 36), (66, 76, 94)),
}


def _load_font(candidates: List[str], size: int):
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()


def _parse_hex_rgb(hex_str: str, fallback: Tuple[int, int, int] = (96, 165, 250)) -> Tuple[int, int, int]:
    clean = (hex_str or "").lstrip("#").strip()
    if len(clean) == 6:
        try:
            return (int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16))
        except ValueError:
            pass
    return fallback


def _fmt_utc_compact(iso: str) -> str:
    try:
        dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%d %b %Y · %H:%M UTC").lstrip("0")
    except Exception:
        return datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC").lstrip("0")


def _fmt_hhmm_utc(iso: str) -> str:
    try:
        dt = datetime.fromisoformat((iso or "").replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        return dt.strftime("%H:%M UTC")
    except Exception:
        return datetime.now(timezone.utc).strftime("%H:%M UTC")


def _truncate(text: str, font, max_w: int, draw: ImageDraw.ImageDraw) -> str:
    s = (text or "").strip()
    if draw.textlength(s, font=font) <= max_w:
        return s
    while len(s) > 4 and draw.textlength(s + "…", font=font) > max_w:
        s = s[:-1]
    return s.rstrip(" .,-_/") + "…"


def _draw_vcenter_text(
    draw: ImageDraw.ImageDraw,
    x: int,
    cy: int,
    text: str,
    font,
    fill: Tuple[int, int, int],
) -> int:
    bbox = draw.textbbox((0, 0), text, font=font)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    ty = cy - th // 2 - bbox[1]
    draw.text((x - bbox[0], ty), text, font=font, fill=fill)
    return int(tw)


def _draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    font,
    text_fill: Tuple[int, int, int],
    bg_fill: Tuple[int, int, int],
    border_fill: Optional[Tuple[int, int, int]] = None,
    pad_x: int = 14,
    radius: int = 8,
    fixed_h: int = 34,
    max_w: Optional[int] = None,
) -> Tuple[int, int]:
    if max_w is not None:
        text = _truncate(text, font, max(40, max_w - pad_x * 2), draw)
    bbox = draw.textbbox((0, 0), text, font=font)
    tw = bbox[2] - bbox[0]
    w = int(tw + pad_x * 2)
    draw.rounded_rectangle(
        [x, y, x + w, y + fixed_h],
        radius=radius,
        fill=bg_fill,
        outline=border_fill if border_fill is not None else bg_fill,
        width=1 if border_fill is not None else 0,
    )
    _draw_vcenter_text(draw, x + pad_x, y + fixed_h // 2, text, font, text_fill)
    return w, fixed_h


# ---------------------------------------------------------------------------
# Authentic Floating Vector Provider Marks (4x supersampled LANCZOS)
# ---------------------------------------------------------------------------


def _make_gemini_spark(size: int, badge_bg: bool = False) -> Image.Image:
    if GEMINI_SPARKLE_PATH.exists():
        raw = Image.open(GEMINI_SPARKLE_PATH).convert("RGBA")
        if not badge_bg:
            return raw.resize((size, size), Image.Resampling.LANCZOS)
        ss = size * 4
        out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
        ImageDraw.Draw(out).rounded_rectangle(
            [0, 0, ss - 1, ss - 1],
            radius=int(ss * 0.24),
            fill=(26, 30, 38, 255),
            outline=(56, 64, 78, 255),
            width=3,
        )
        inner = int(ss * 0.72)
        pad = (ss - inner) // 2
        out.alpha_composite(raw.resize((inner, inner), Image.Resampling.LANCZOS), (pad, pad))
        return out.resize((size, size), Image.Resampling.LANCZOS)

    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    if badge_bg:
        ImageDraw.Draw(out).rounded_rectangle(
            [0, 0, ss - 1, ss - 1],
            radius=int(ss * 0.24),
            fill=(26, 30, 38, 255),
            outline=(56, 64, 78, 255),
            width=3,
        )
    mask = Image.new("L", (ss, ss), 0)
    c = ss / 2.0
    r_out = ss * (0.35 if badge_bg else 0.47)
    pts = []
    for deg in range(0, 360, 2):
        rad = math.radians(deg)
        cs, sn = math.cos(rad), math.sin(rad)
        denom = (abs(cs) ** 0.54 + abs(sn) ** 0.54) ** (1.0 / 0.54)
        r = r_out / denom if denom else 0.0
        pts.append((c + r * cs, c + r * sn))
    ImageDraw.Draw(mask).polygon(pts, fill=255)

    gs = 96
    grad = Image.new("RGBA", (gs, gs), (0, 0, 0, 0))
    px = grad.load()
    anchors = [
        (0.50, 0.12, (234, 67, 53), 1.25),
        (0.12, 0.50, (251, 188, 5), 1.10),
        (0.50, 0.88, (52, 168, 83), 1.15),
        (0.88, 0.50, (66, 133, 244), 1.55),
        (0.56, 0.48, (66, 133, 244), 1.15),
    ]
    for py in range(gs):
        ny = py / (gs - 1)
        for pxx in range(gs):
            nx = pxx / (gs - 1)
            w_sum = rr = gg = bb = 0.0
            for ax, ay, col, boost in anchors:
                dist2 = (nx - ax) ** 2 + (ny - ay) ** 2 + 0.032
                w = boost / (dist2 ** 1.65)
                w_sum += w
                rr += col[0] * w
                gg += col[1] * w
                bb += col[2] * w
            px[pxx, py] = (int(rr / w_sum), int(gg / w_sum), int(bb / w_sum), 255)

    star = grad.resize((ss, ss), Image.Resampling.BICUBIC)
    star.putalpha(mask)
    out.alpha_composite(star)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_google_g_mark(size: int, bg_rgb: Tuple[int, int, int] = (35, 36, 40)) -> Image.Image:
    """Clean floating 4-color Google G (no outer box, LuminaBench style)."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    cx = cy = ss // 2
    r_out = int(ss * 0.43)
    r_in = int(ss * 0.25)
    ring_w = r_out - r_in
    bbox = [cx - r_out, cy - r_out, cx + r_out, cy + r_out]

    d.arc(bbox, start=208, end=322, fill=(234, 67, 53, 255), width=ring_w)
    d.arc(bbox, start=138, end=214, fill=(251, 188, 5, 255), width=ring_w)
    d.arc(bbox, start=42, end=144, fill=(52, 168, 83, 255), width=ring_w)
    d.arc(bbox, start=-4, end=46, fill=(66, 133, 244, 255), width=ring_w)

    bar_h = int(ring_w * 0.90)
    # Cut interior cleanly to transparent then place horizontal blue bar
    inner_mask = Image.new("L", (ss, ss), 255)
    ImageDraw.Draw(inner_mask).ellipse([cx - r_in, cy - r_in, cx + r_in, cy + r_in], fill=0)
    # Composite alpha
    cur_a = out.split()[3]
    out.putalpha(Image.composite(cur_a, Image.new("L", (ss, ss), 0), inner_mask))
    d = ImageDraw.Draw(out)
    d.rectangle([cx + int(ss * 0.01), cy - bar_h // 2, cx + r_out - 2, cy + bar_h // 2], fill=(66, 133, 244, 255))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_minimax_waveform(size: int) -> Image.Image:
    """Floating MiniMax coral-pink-to-orange continuous sinuous waveform mark."""
    ss = size * 4
    mask = Image.new("L", (ss, ss), 0)
    md = ImageDraw.Draw(mask)
    stroke = max(16, int(ss * 0.080))
    hr = stroke / 2.0

    # 6 smooth vertical pillars connected cleanly end-to-end with semicircles (matches official MiniMax emblem)
    xs = [int(ss * f) for f in (0.10, 0.26, 0.42, 0.58, 0.74, 0.90)]
    # Each vertical segment goes from y_a to y_b where adjacent segments share the exact U-turn y!
    # Pillar 0: short left tail down into bottom U(0-1)
    # Pillar 1: bottom U(0-1) up to top U(1-2)
    # Pillar 2: top U(1-2) down to bottom U(2-3)
    # Pillar 3: bottom U(2-3) up to top U(3-4)
    # Pillar 4: top U(3-4) down to bottom U(4-5)
    # Pillar 5: bottom U(4-5) up to right tail
    y_bot01 = int(ss * 0.62)
    y_top12 = int(ss * 0.34)
    y_bot23 = int(ss * 0.72)
    y_top34 = int(ss * 0.22)
    y_bot45 = int(ss * 0.68)

    segments = [
        (xs[0], int(ss * 0.48), y_bot01),
        (xs[1], y_top12, y_bot01),
        (xs[2], y_top12, y_bot23),
        (xs[3], y_top34, y_bot23),
        (xs[4], y_top34, y_bot45),
        (xs[5], int(ss * 0.38), y_bot45),
    ]

    def draw_capsule(x1: float, y1: float, x2: float, y2: float) -> None:
        md.line([(x1, y1), (x2, y2)], fill=255, width=stroke)
        md.ellipse([x1 - hr, y1 - hr, x1 + hr, y1 + hr], fill=255)
        md.ellipse([x2 - hr, y2 - hr, x2 + hr, y2 + hr], fill=255)

    for x, ya, yb in segments:
        draw_capsule(x, ya, x, yb)

    turns = [
        (0, 1, True, y_bot01),
        (1, 2, False, y_top12),
        (2, 3, True, y_bot23),
        (3, 4, False, y_top34),
        (4, 5, True, y_bot45),
    ]
    for i, j, is_bottom, y_join in turns:
        x_mid = (xs[i] + xs[j]) / 2.0
        rad = (xs[j] - xs[i]) / 2.0
        a0, a1 = (0, 180) if is_bottom else (180, 360)
        pts = [
            (x_mid + math.cos(math.radians(deg)) * rad, y_join + math.sin(math.radians(deg)) * rad)
            for deg in range(a0, a1 + 1, 5)
        ]
        for p1, p2 in zip(pts, pts[1:]):
            draw_capsule(p1[0], p1[1], p2[0], p2[1])

    grad = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    c_left = (236, 36, 134)
    c_mid = (244, 63, 94)
    c_right = (249, 115, 42)
    for x in range(ss):
        t = x / max(1, ss - 1)
        if t < 0.5:
            u = t * 2.0
            col = tuple(int(c_left[k] * (1 - u) + c_mid[k] * u) for k in range(3))
        else:
            u = (t - 0.5) * 2.0
            col = tuple(int(c_mid[k] * (1 - u) + c_right[k] * u) for k in range(3))
        gd.line([(x, 0), (x, ss)], fill=(*col, 255))

    grad.putalpha(mask)
    return grad.resize((size, size), Image.Resampling.LANCZOS)


def _make_openai_knot(size: int) -> Image.Image:
    """Crisp floating pure-white 6-petal OpenAI interlocking hexagonal blossom."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    cx = cy = ss / 2.0
    stroke = max(14, int(ss * 0.062))
    hr = stroke / 2.0
    r_inner = ss * 0.135
    r_loop = ss * 0.185
    d_center = ss * 0.235

    def cap_line(p1, p2):
        d.line([p1, p2], fill=(255, 255, 255, 255), width=stroke)
        for px, py in (p1, p2):
            d.ellipse([px - hr, py - hr, px + hr, py + hr], fill=(255, 255, 255, 255))

    # Draw 6 interlocking OpenAI rounded-lobe petals + tangent inner hexagon bars
    for i in range(6):
        ang = math.radians(i * 60 - 90)
        next_ang = math.radians((i + 1) * 60 - 90)
        # Outer lobe arc centered around petal center
        lcx = cx + math.cos(ang) * d_center
        lcy = cy + math.sin(ang) * d_center
        start_deg = (i * 60 - 90) - 108
        end_deg = (i * 60 - 90) + 108
        arc_pts = [
            (lcx + math.cos(math.radians(a)) * r_loop, lcy + math.sin(math.radians(a)) * r_loop)
            for a in range(int(start_deg), int(end_deg) + 1, 6)
        ]
        for p1, p2 in zip(arc_pts, arc_pts[1:]):
            cap_line(p1, p2)
        # Connect lobe arm cleanly into inner hexagon edge
        v1 = (cx + math.cos(ang + math.radians(30)) * r_inner, cy + math.sin(ang + math.radians(30)) * r_inner)
        v2 = (cx + math.cos(next_ang + math.radians(30)) * r_inner, cy + math.sin(next_ang + math.radians(30)) * r_inner)
        cap_line(v1, v2)
        cap_line(arc_pts[-1], v1)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_anthropic_mark(size: int) -> Image.Image:
    """Floating warm-terracotta Anthropic A\\ geometric mark."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    col = (229, 126, 86, 255)
    # Left 'A' with cutout
    a_pts = [
        (ss * 0.30, ss * 0.18),
        (ss * 0.44, ss * 0.18),
        (ss * 0.65, ss * 0.82),
        (ss * 0.51, ss * 0.82),
        (ss * 0.46, ss * 0.67),
        (ss * 0.27, ss * 0.67),
        (ss * 0.22, ss * 0.82),
        (ss * 0.08, ss * 0.82),
    ]
    d.polygon(a_pts, fill=col)
    # Inner triangle cutout
    hole = [(ss * 0.365, ss * 0.34), (ss * 0.425, ss * 0.54), (ss * 0.305, ss * 0.54)]
    mask = Image.new("L", (ss, ss), 255)
    ImageDraw.Draw(mask).polygon(hole, fill=0)
    out.putalpha(Image.composite(out.split()[3], Image.new("L", (ss, ss), 0), mask))
    # Right slanted '\'
    d = ImageDraw.Draw(out)
    s_pts = [
        (ss * 0.56, ss * 0.18),
        (ss * 0.70, ss * 0.18),
        (ss * 0.92, ss * 0.82),
        (ss * 0.78, ss * 0.82),
    ]
    d.polygon(s_pts, fill=col)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_qwen_mark(size: int) -> Image.Image:
    """Floating Qwen 6-petal purple geometric star-rosette emblem."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    cx = cy = ss / 2.0
    # Draw 6 sharp overlapping indigo-violet star petals (official Qwen star rosette silhouette)
    r_tip = ss * 0.44
    r_mid = ss * 0.22
    r_core = ss * 0.14
    for i in range(6):
        ang = math.radians(i * 60 - 90)
        a_l = ang - math.radians(24)
        a_r = ang + math.radians(24)
        col = (124, 92, 255, 255) if i % 2 == 0 else (168, 85, 247, 255)
        petal = [
            (cx + math.cos(ang) * r_tip, cy + math.sin(ang) * r_tip),
            (cx + math.cos(a_r) * r_mid, cy + math.sin(a_r) * r_mid),
            (cx + math.cos(ang + math.radians(30)) * r_core, cy + math.sin(ang + math.radians(30)) * r_core),
            (cx + math.cos(a_l) * r_mid, cy + math.sin(a_l) * r_mid),
        ]
        d.polygon(petal, fill=col)
    # Clean central hexagonal negative-space cutout (distinctive Qwen center)
    hex_r = ss * 0.13
    hex_pts = [
        (cx + math.cos(math.radians(i * 60 - 90)) * hex_r, cy + math.sin(math.radians(i * 60 - 90)) * hex_r)
        for i in range(6)
    ]
    mask = Image.new("L", (ss, ss), 255)
    ImageDraw.Draw(mask).polygon(hex_pts, fill=0)
    out.putalpha(Image.composite(out.split()[3], Image.new("L", (ss, ss), 0), mask))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_zai_mark(size: int) -> Image.Image:
    """Bold Z.ai black rounded tile with crisp white geometric Z."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    d.rounded_rectangle([0, 0, ss - 1, ss - 1], radius=int(ss * 0.22), fill=(10, 11, 14, 255), outline=(56, 62, 74, 255), width=6)
    col = (255, 255, 255, 255)
    # Top bar
    d.polygon([(ss * 0.20, ss * 0.22), (ss * 0.78, ss * 0.22), (ss * 0.72, ss * 0.35), (ss * 0.20, ss * 0.35)], fill=col)
    # Diagonal slash
    d.polygon([(ss * 0.62, ss * 0.33), (ss * 0.80, ss * 0.33), (ss * 0.38, ss * 0.78), (ss * 0.20, ss * 0.78)], fill=col)
    # Bottom bar
    d.polygon([(ss * 0.28, ss * 0.65), (ss * 0.80, ss * 0.65), (ss * 0.80, ss * 0.78), (ss * 0.22, ss * 0.78)], fill=col)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_mistral_mark(size: int) -> Image.Image:
    """Floating 5-row Mistral pixel M with yellow->orange->red gradient."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    rows = [
        ((255, 216, 0, 255), [0, 1, 5, 6]),
        ((255, 175, 0, 255), [0, 1, 2, 4, 5, 6]),
        ((255, 130, 5, 255), [0, 1, 2, 3, 4, 5, 6]),
        ((250, 82, 15, 255), [0, 1, 3, 5, 6]),
        ((225, 5, 0, 255), [0, 1, 5, 6]),
    ]
    cell = int(ss * 0.115)
    ox = (ss - 7 * cell) // 2
    oy = (ss - 5 * cell) // 2
    for r_idx, (col, cols) in enumerate(rows):
        for c_idx in cols:
            x0 = ox + c_idx * cell
            y0 = oy + r_idx * cell
            d.rectangle([x0, y0, x0 + cell - 2, y0 + cell - 2], fill=col)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_microsoft_mark(size: int) -> Image.Image:
    """Floating 4-color Microsoft tile mark."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    pad = int(ss * 0.12)
    gap = int(ss * 0.05)
    tile = (ss - 2 * pad - gap) // 2
    tiles = [
        (pad, pad, (242, 80, 34, 255)),
        (pad + tile + gap, pad, (127, 186, 0, 255)),
        (pad, pad + tile + gap, (0, 164, 239, 255)),
        (pad + tile + gap, pad + tile + gap, (255, 185, 0, 255)),
    ]
    for x, y, col in tiles:
        d.rectangle([x, y, x + tile, y + tile], fill=col)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_xai_mark(size: int) -> Image.Image:
    """Floating crisp white xAI diagonal slash X."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    # Main thick "\" bar
    d.polygon([(ss * 0.16, ss * 0.16), (ss * 0.34, ss * 0.16), (ss * 0.84, ss * 0.84), (ss * 0.66, ss * 0.84)], fill=(255, 255, 255, 255))
    # Upper-right "/" stroke
    d.polygon([(ss * 0.72, ss * 0.16), (ss * 0.86, ss * 0.16), (ss * 0.56, ss * 0.52), (ss * 0.44, ss * 0.52)], fill=(255, 255, 255, 255))
    # Lower-left "/" stroke
    d.polygon([(ss * 0.42, ss * 0.54), (ss * 0.52, ss * 0.54), (ss * 0.28, ss * 0.84), (ss * 0.16, ss * 0.84)], fill=(196, 204, 218, 255))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_meta_mark(size: int) -> Image.Image:
    """Floating Meta bright blue infinity loop."""
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    cx = cy = ss / 2.0
    stroke = max(18, int(ss * 0.10))
    pts = []
    for deg in range(0, 361, 3):
        t = math.radians(deg)
        denom = 1.0 + math.sin(t) ** 2
        x = cx + (ss * 0.38) * math.cos(t) / denom
        y = cy + (ss * 0.36) * math.sin(t) * math.cos(t) / denom
        pts.append((x, y))
    for p1, p2 in zip(pts, pts[1:]):
        d.line([p1, p2], fill=(59, 130, 246, 255), width=stroke)
        hr = stroke / 2.0
        d.ellipse([p1[0] - hr, p1[1] - hr, p1[0] + hr, p1[1] + hr], fill=(59, 130, 246, 255))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_provider_badge(
    provider_slug: str,
    accent_rgb: Tuple[int, int, int],
    size: int = 132,
    use_gemini_spark: bool = False,
) -> Image.Image:
    """Return an official transparent provider logo PNG from docs/logos/<slug>.png (no box)."""
    slug = (provider_slug or "").lower().strip()
    logo_file = LOGOS_DIR / f"{slug}.png"
    if slug and logo_file.exists():
        try:
            return Image.open(logo_file).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
        except Exception:
            pass

    if slug == "google":
        return _make_gemini_spark(size, badge_bg=False) if use_gemini_spark else _make_google_g_mark(size)
    if slug == "openai":
        return _make_openai_knot(size)
    if slug == "minimax":
        return _make_minimax_waveform(size)
    if slug == "anthropic":
        return _make_anthropic_mark(size)
    if slug == "qwen":
        return _make_qwen_mark(size)
    if slug == "zai":
        return _make_zai_mark(size)
    if slug == "mistral":
        return _make_mistral_mark(size)
    if slug in ("microsoft", "azure"):
        return _make_microsoft_mark(size)
    if slug == "xai":
        return _make_xai_mark(size)
    if slug == "meta":
        return _make_meta_mark(size)

    # Clean minimalist floating ring emblem for remaining labs (DeepSeek, NVIDIA, Kimi, etc.)
    ss = size * 4
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    r, g, b = accent_rgb
    pad = int(ss * 0.08)
    d.ellipse([pad, pad, ss - pad, ss - pad], fill=(max(16, r // 8), max(18, g // 8), max(22, b // 8), 255), outline=(r, g, b, 255), width=14)
    _, mono = PROVIDER_PALETTE.get(slug, (accent_rgb, (slug[:2].upper() or "AI")))
    font_sz = int(ss * (0.42 if len(mono) == 1 else (0.34 if len(mono) == 2 else 0.26)))
    f_mono = _load_font(_SANS_BOLD_FONTS, font_sz)
    bbox = d.textbbox((0, 0), mono, font=f_mono)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text(((ss - tw) // 2 - bbox[0], (ss - th) // 2 - bbox[1]), mono, font=f_mono, fill=(255, 255, 255, 255))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _make_sw_square(size: int, circular: bool = False) -> Image.Image:
    ss = size * 4
    if STATSWIRE_LOGO_PATH.exists():
        raw = Image.open(STATSWIRE_LOGO_PATH).convert("RGBA").resize((ss, ss), Image.Resampling.LANCZOS)
        mask = Image.new("L", (ss, ss), 0)
        if circular:
            ImageDraw.Draw(mask).ellipse([0, 0, ss - 1, ss - 1], fill=255)
        else:
            ImageDraw.Draw(mask).rounded_rectangle([0, 0, ss - 1, ss - 1], radius=int(ss * 0.24), fill=255)
        out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
        out.paste(raw, (0, 0), mask)
        return out.resize((size, size), Image.Resampling.LANCZOS)
    out = Image.new("RGBA", (ss, ss), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    if circular:
        d.ellipse([0, 0, ss - 1, ss - 1], fill=(24, 26, 32, 255), outline=(88, 101, 242, 255), width=6)
    else:
        d.rounded_rectangle([0, 0, ss - 1, ss - 1], radius=int(ss * 0.24), fill=(24, 26, 32, 255), outline=(88, 101, 242, 255), width=5)
    f = _load_font(_SANS_BOLD_FONTS, int(ss * 0.42))
    bbox = d.textbbox((0, 0), "SW", font=f)
    d.text(((ss - (bbox[2] - bbox[0])) // 2 - bbox[0], (ss - (bbox[3] - bbox[1])) // 2 - bbox[1]), "SW", font=f, fill=(138, 180, 248, 255))
    return out.resize((size, size), Image.Resampling.LANCZOS)


def _mention_colors(rgb: Tuple[int, int, int]) -> Tuple[Tuple[int, int, int], Tuple[int, int, int]]:
    """Return authentic Discord mention pill (bg_rgb, fg_rgb) tinted from provider color."""
    r, g, b = rgb
    bg = (max(28, int(26 + r * 0.16)), max(28, int(27 + g * 0.16)), max(32, int(30 + b * 0.16)))
    fg = (min(255, int(r * 0.85 + 50)), min(255, int(g * 0.85 + 50)), min(255, int(b * 0.85 + 50)))
    return bg, fg


def _is_clean_display_model_id(model_id: str) -> bool:
    """True for plain lowercase hyphenated IDs that humanize safely.

    Provider-prefixed (``openai/gpt-…``), underscored, PascalCase (RPC method
    names), space-bearing, and hash-suffixed IDs (``…-d72a8848``, Docker rebuild
    tags) are evidence strings — they must stay verbatim on the PNG.
    """
    mid = str(model_id or "").strip()
    if not mid or len(mid) > 80:
        return False
    if any(ch.isupper() for ch in mid):
        return False
    if any(ch in mid for ch in ("/", "\\", "_", ":", " ", "`")):
        return False
    if re.search(r"\.(?=[A-Za-z])", mid):
        # Dotted provider prefixes (global.openai.gpt-…, us.openai.…) are
        # routing evidence, not plain model IDs — keep verbatim.
        return False
    parts = mid.split("-")
    if any(not p for p in parts):
        return False
    for part in parts:
        if (
            len(part) >= 6
            and re.fullmatch(r"[0-9a-f]+", part)
            and any(ch.isdigit() for ch in part)
            and any(ch.isalpha() for ch in part)
        ):
            return False
    return True


def _display_model_id(
    model_id: str,
    display_name: str = "",
    *,
    item: Optional[Dict[str, Any]] = None,
    is_checkpoint: bool = False,
) -> str:
    """PNG bullet label: humanized for clean IDs, verbatim otherwise.

    Scanners already store a humanized ``name`` for most models (e.g. live-API
    ``gpt-6.3-astra`` → ``GPT 6.3 Astra``); prefer it when it looks like a clean
    display name, else derive one with :func:`humanize_model_id`. Docker tags,
    RPC routes/methods, checkpoints, and provider-prefixed/hash IDs stay raw.
    The Discord embed text still carries the raw ID in ticks for verification.
    """
    mid = str(model_id or "").strip()
    if not mid or is_checkpoint:
        return mid
    item = item or {}
    scanners: Set[str] = set()
    if item.get("scanner"):
        scanners.add(str(item["scanner"]).lower().strip())
    for src in (item.get("sources") or []):
        if isinstance(src, dict) and src.get("scanner"):
            scanners.add(str(src["scanner"]).lower().strip())
    is_feature_rpc = (
        bool(item.get("is_feature_rpc"))
        or str(item.get("category") or "").lower() == "feature-rpc-diff"
        or "FEATURE RPC" in str(item.get("header") or "").upper()
    )
    if is_feature_rpc or "docker-hub" in scanners or mid.startswith("/google."):
        return mid
    if not _is_clean_display_model_id(mid):
        return mid
    name = str(display_name or "").strip()
    if (
        name
        and name.lower() != mid.lower()
        and not any(ch in name for ch in ("/", "\\", "_", ":", "`", "—", "–"))
        and not _is_clean_display_model_id(name.replace(" ", "-"))
    ):
        return name
    return humanize_model_id(mid)


def _headline_for_item(
    prov_display: str,
    kind: str,
    model_count: int,
    is_checkpoint: bool = False,
    *,
    is_feature_rpc: bool = False,
    is_metadata_diff: bool = False,
    pulled_from_api: bool = False,
    scanners: Optional[Set[str]] = None,
    title: str = "",
) -> str:
    if is_feature_rpc:
        sc = scanners or set()
        if "antigravity-cli" in sc:
            return "New Antigravity CLI RPC"
        if "antigravity" in sc:
            return "New Antigravity RPC"
        return f"New {prov_display} RPC"
    if is_metadata_diff and title:
        return title
    if pulled_from_api:
        return f"Pulled {prov_display} {'Models' if model_count > 1 else 'Model'}"
    if is_checkpoint:
        return f"New {prov_display} Checkpoint"
    sc = scanners or set()
    if sc and sc == {"vertex-ai-quotas"} and kind != "release":
        return f"New {prov_display} model{'s' if model_count > 1 else ''} in cloud quotas"
    if kind == "registry":
        return f"{prov_display} registry update"
    if kind == "leak":
        return f"New {prov_display} Model {'IDs' if model_count > 1 else 'ID'}"
    if kind == "unverified":
        return f"Unverified {prov_display} model signal"
    return f"New {prov_display} Model{'s' if model_count > 1 else ''}"


def resolve_card_headline(item: Dict[str, Any]) -> str:
    """Resolve the accurate card / Discord embed headline for any story or raw card."""
    explicit = str(item.get("card_headline") or "").strip()
    if explicit == "New Antigravity Feature RPC":
        return "New Antigravity RPC"
    if explicit in ("New Antigravity CLI RPC", "New AGY CLI RPC"):
        return "New Antigravity CLI RPC"
    # Legacy generic headlines stored by older builds ("ID in Docker Hub",
    # "Registry listing", "Model listing", "Listed on Live Provider API",
    # "New X Quota ID", "New X Signal") fall through and are recomputed below
    # in plain English, so already-published stories/cards pick up the new
    # naming without a rebuild.
    is_legacy_generic = (
        explicit == "Registry listing"
        or explicit == "Model listing"
        or explicit.startswith("Listed on Live Provider")
        or explicit.startswith("ID in ")
        or (explicit.startswith("New ") and explicit.endswith(" Quota ID"))
        or (explicit.startswith("New ") and explicit.endswith(" Signal") and "model signal" not in explicit.lower())
    )
    if explicit and not is_legacy_generic:
        return explicit
    slug = str(item.get("provider_slug") or "opensource").lower().strip()
    raw_prov = str(item.get("provider_name") or "").strip()
    if raw_prov.lower() in ("ai model identifiers", "multi-provider", "unknown"):
        raw_prov = "AI"
    default_disp, _ = PROVIDER_DISPLAY.get(slug, (raw_prov or "AI", "@Models"))
    prov_display = default_disp if slug in PROVIDER_DISPLAY else (raw_prov or default_disp)

    from tracker.stories import displayed_models
    raw_models = displayed_models(item)
    is_ckpt = any(isinstance(m, dict) and m.get("uuid") for m in raw_models)
    model_ids: List[str] = []
    seen_m: Set[str] = set()
    for m in raw_models:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or m.get("name") or "").strip()
        if mid and mid.lower() not in seen_m:
            seen_m.add(mid.lower())
            model_ids.append(mid)
    scanners: Set[str] = set()
    if item.get("scanner"):
        scanners.add(str(item["scanner"]).lower().strip())
    for src in (item.get("sources") or []):
        if isinstance(src, dict) and src.get("scanner"):
            scanners.add(str(src["scanner"]).lower().strip())

    is_feature_rpc = (
        bool(item.get("is_feature_rpc"))
        or str(item.get("category") or "").lower() == "feature-rpc-diff"
        or "FEATURE RPC" in str(item.get("header") or "").upper()
        or any(mid.startswith("/google.internal.") for mid in model_ids)
    )
    kind = str(item.get("kind") or "").lower().strip()
    if not kind:
        if item.get("intelligence"):
            kind = "registry" if item.get("event_label") == "Registry update" else "unverified"
        else:
            kind = "leak"
    if not (is_feature_rpc or is_ckpt or item.get("is_metadata_diff") or item.get("pulled_from_api") or item.get("is_removal")):
        # Live /models additions get the short tracker-standard headline
        # ("New OpenAI Model") regardless of leak/release taxonomy; the
        # surface stays visible in the PNG source pill and Discord source line.
        # Pulled/staging removals are excluded above and keep "Pulled …".
        from tracker.stories import active_source, observation_headline

        if kind != "registry" and str(active_source(item).get("scanner") or "").lower() == "live-api-diff":
            return f"New {prov_display} Model{'s' if len(model_ids) > 1 else ''}"
        observed = observation_headline(item)
        if observed:
            return observed
    return _headline_for_item(
        prov_display,
        kind,
        max(1, len(model_ids)),
        is_checkpoint=is_ckpt,
        is_feature_rpc=is_feature_rpc,
        is_metadata_diff=bool(item.get("is_metadata_diff")),
        pulled_from_api=bool(item.get("pulled_from_api")),
        scanners=scanners,
        title=str(item.get("title") or "").strip(),
    )


def _render_leaderboard_card_png(item: Dict[str, Any]) -> Optional[bytes]:
    """Render a crisp 1200x760 dark-mode Discord Top-20 leaderboard PNG card (no watermark)."""
    if Image is None or ImageDraw is None or ImageFont is None:
        return None
    rows = [r for r in (item.get("leaderboard_top20") or [])[:20] if isinstance(r, dict)]
    if not rows:
        return None

    W, H = 1200, 760
    BG_OUTER = (26, 27, 30)
    BG_EMBED = (35, 36, 40)
    BD_EMBED = (49, 51, 56)
    BG_PILL = (24, 25, 28)
    LINK_BLUE = (122, 162, 247)
    DISCORD_BLURPLE = (88, 101, 242)
    ACCENT = _parse_hex_rgb(str(item.get("accent_color") or "#7c3aed"), (124, 58, 237))

    f_bot = _load_font(_SANS_BOLD_FONTS, 28)
    f_app = _load_font(_SANS_BOLD_FONTS, 17)
    f_time = _load_font(_SANS_REG_FONTS, 21)
    f_title = _load_font(_SANS_BOLD_FONTS, 30)
    f_sub = _load_font(_SANS_REG_FONTS, 20)
    f_row = _load_font(_SANS_BOLD_FONTS, 20)
    f_rank = _load_font(_SANS_BOLD_FONTS, 20)
    f_score = _load_font(_MONO_BOLD_FONTS, 18)
    f_badge = _load_font(_SANS_BOLD_FONTS, 15)
    f_foot = _load_font(_SANS_BOLD_FONTS, 22)

    iso_ts = str(item.get("updated_at") or item.get("detected_at") or item.get("observed_at") or "")
    ts_short = _fmt_hhmm_utc(iso_ts)
    ts_full = _fmt_utc_compact(iso_ts)
    title_txt = str(item.get("leaderboard_title") or item.get("title") or "Artificial Analysis — Intelligence Index · Top 20").strip()

    outer_pad_x, outer_pad_y = 36, 28
    avatar_sz = 58
    embed_x0 = outer_pad_x + avatar_sz + 18
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 72
    embed_y1 = H - outer_pad_y
    inner_lx = embed_x0 + 34
    inner_rx = embed_x1 - 30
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
    w_tag, _ = _draw_pill(draw, embed_x0, sub_y - 12, "@Leaderboard", f_time, text_fill=(196, 181, 253), bg_fill=(44, 34, 68), pad_x=10, radius=6, fixed_h=28)
    _draw_vcenter_text(draw, embed_x0 + w_tag + 10, sub_y + 2, f"—  {ts_full}", f_sub, (181, 186, 193))

    draw.rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2)
    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255)
    stripe_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe_layer).rectangle([embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*ACCENT, 255))
    stripe_layer.putalpha(Image.composite(stripe_layer.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe_layer).convert("RGB")
    draw = ImageDraw.Draw(base)

    draw.text((inner_lx, embed_y0 + 22), _truncate(title_txt, f_title, inner_rx - inner_lx, draw), font=f_title, fill=(138, 180, 248))

    grid_top = embed_y0 + 76
    col_gap = 28
    col_w = ((inner_rx - inner_lx) - col_gap) // 2
    row_h = 49
    medal_colors = {1: (250, 204, 21), 2: (203, 213, 225), 3: (217, 119, 6)}

    for idx, r in enumerate(rows):
        col = 1 if idx >= 10 else 0
        row_i = idx % 10
        rx = inner_lx + col * (col_w + col_gap)
        ry = grid_top + row_i * row_h
        cy = ry + row_h // 2
        if row_i > 0:
            draw.line([(rx, ry), (rx + col_w, ry)], fill=(46, 48, 54), width=1)

        try:
            rank_num = int(r.get("rank", idx + 1))
        except (TypeError, ValueError):
            rank_num = idx + 1
        rank_col = medal_colors.get(rank_num, (156, 163, 175))
        _draw_vcenter_text(draw, rx + 2, cy, f"#{rank_num}", f_rank, rank_col)

        try:
            score_val = float(r.get("score") or 0.0)
        except (TypeError, ValueError):
            score_val = 0.0
        unit_txt = str(item.get("leaderboard_unit") or "")
        score_txt = f"{score_val:.2f}{unit_txt}"
        try:
            delta_val = int(r.get("delta") or 0)
        except (TypeError, ValueError):
            delta_val = 0

        # Measure right-side badge + score pill width from right edge inward
        right_x = rx + col_w
        if r.get("is_new"):
            bw = int(draw.textlength("NEW", font=f_badge) + 16)
            _draw_pill(draw, right_x - bw, cy - 12, "NEW", f_badge, text_fill=(74, 222, 128), bg_fill=(15, 42, 28), border_fill=(38, 108, 66), pad_x=8, radius=6, fixed_h=24)
            right_x -= bw + 8
        elif delta_val != 0:
            d_txt = f"+{delta_val}" if delta_val > 0 else f"-{abs(delta_val)}"
            d_fg = (74, 222, 128) if delta_val > 0 else (248, 113, 113)
            dw = int(draw.textlength(d_txt, font=f_badge))
            _draw_vcenter_text(draw, right_x - dw, cy, d_txt, f_badge, d_fg)
            right_x -= dw + 10

        sw_pill = int(draw.textlength(score_txt, font=f_score) + 18)
        _draw_pill(draw, right_x - sw_pill, cy - 14, score_txt, f_score, text_fill=(226, 232, 240), bg_fill=BG_PILL, border_fill=(62, 66, 75), pad_x=9, radius=6, fixed_h=28)
        right_x -= sw_pill + 10

        name_x = rx + 46
        name_max_w = max(80, right_x - name_x)
        name_txt = _truncate(str(r.get("name") or r.get("slug") or ""), f_row, name_max_w, draw)
        _draw_vcenter_text(draw, name_x, cy, name_txt, f_row, (255, 255, 255) if r.get("is_new") else (229, 231, 235))

    draw.line([(inner_lx, y_footer), (inner_rx, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(32, circular=True)
    fy_c = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy_c - 16), sw)
    fx = inner_lx + 42
    f_foot_lb = _load_font(_SANS_BOLD_FONTS, 20)
    fx += _draw_vcenter_text(draw, fx, fy_c, "Developed by ", f_foot_lb, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, "@StatsWire", f_foot_lb, LINK_BLUE)
    fx += _draw_vcenter_text(draw, fx, fy_c, " on X · Join Discord: ", f_foot_lb, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, DISCORD_INVITE_SHORT, f_foot_lb, LINK_BLUE)
    lb_src = str(item.get("leaderboard_source") or "artificialanalysis.ai").strip()
    data_lbl = f"Data: {lb_src}"
    data_w = int(draw.textlength(data_lbl, font=f_foot_lb))
    if fx + 24 + data_w <= inner_rx:
        _draw_vcenter_text(draw, inner_rx - data_w, fy_c, data_lbl, f_foot_lb, (148, 155, 164))

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _tokenize_rich_markdown(text: str) -> List[Tuple[str, str]]:
    """Split a markdown insight string into (kind, token) tuples: 'code' | 'bold' | 'text'."""
    parts: List[Tuple[str, str]] = []
    pattern = re.compile(r"(`[^`\n]+`|\*\*[^*\n]+\*\*)")
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            parts.append(("text", text[pos : m.start()]))
        tok = m.group(0)
        if tok.startswith("`") and tok.endswith("`"):
            parts.append(("code", tok[1:-1]))
        elif tok.startswith("**") and tok.endswith("**"):
            parts.append(("bold", tok[2:-2]))
        pos = m.end()
    if pos < len(text):
        parts.append(("text", text[pos:]))

    # Break 'text' and 'bold' spans into word-level tokens preserving spaces for clean wrapping;
    # keep 'code' spans atomic (unless super long) so inline code pills never tear awkwardly.
    tokens: List[Tuple[str, str]] = []
    for kind, val in parts:
        if kind == "code":
            tokens.append(("code", val))
        else:
            for chunk in re.findall(r"\S+\s*|\s+", val):
                if chunk:
                    tokens.append((kind, chunk))
    return tokens


def _layout_rich_lines(
    draw: Any,
    tokens: List[Tuple[str, str]],
    max_w: int,
    f_reg: Any,
    f_bold: Any,
    f_code: Any,
) -> List[List[Tuple[str, str, int]]]:
    """Wrap rich (kind, text) tokens into measured lines of [(kind, text, width_px)]."""
    lines: List[List[Tuple[str, str, int]]] = []
    cur_line: List[Tuple[str, str, int]] = []
    cur_w = 0

    def _tok_width(kind: str, val: str) -> int:
        if kind == "code":
            return int(draw.textlength(val, font=f_code)) + 16
        f = f_bold if kind == "bold" else f_reg
        return int(draw.textlength(val, font=f))

    for kind, raw_val in tokens:
        val = raw_val
        if not cur_line and kind != "code":
            val = val.lstrip(" ")
            if not val:
                continue
        tw = _tok_width(kind, val)
        extra_gap = 4 if (cur_line and (kind == "code" or cur_line[-1][0] == "code")) else 0
        if cur_line and cur_w + extra_gap + tw > max_w:
            lines.append(cur_line)
            cur_line = []
            cur_w = 0
            if kind != "code":
                val = val.lstrip(" ")
                if not val:
                    continue
                tw = _tok_width(kind, val)
            extra_gap = 0
        if extra_gap:
            cur_w += extra_gap
        cur_line.append((kind, val, tw))
        cur_w += tw

    if cur_line:
        lines.append(cur_line)
    return lines


def _render_cli_insights_card_png(item: Dict[str, Any]) -> Optional[bytes]:
    """Render a crisp 1200px dark-mode Discord-tracker CLI Insights PNG card with inline code pills."""
    if Image is None or ImageDraw is None or ImageFont is None:
        return None
    insights = [r for r in (item.get("cli_insights") or [])[:4] if isinstance(r, dict)]
    if not insights:
        return None

    W = 1200
    MIN_H = 630
    BG_OUTER = (26, 27, 30)
    BG_EMBED = (35, 36, 40)
    BD_EMBED = (49, 51, 56)
    BG_PILL = (24, 25, 28)
    BD_PILL = (62, 66, 75)
    LINK_BLUE = (122, 162, 247)
    DISCORD_BLURPLE = (88, 101, 242)

    icon_slug = str(item.get("insights_icon_slug") or item.get("provider_slug") or "google").lower().strip()
    tool_slug = str(item.get("insights_tool_slug") or "").lower().strip()
    accent_rgb = _parse_hex_rgb(str(item.get("accent_color") or "#4285f4"), (66, 133, 244))
    mention_map = {
        "antigravity-cli": "@Antigravity",
        "antigravity-insiders": "@Antigravity",
        "antigravity-hub": "@Antigravity",
        "claude-code": "@ClaudeCode",
        "codex": "@Codex",
        "codex-alpha": "@Codex",
        "gemini-cli": "@GeminiCLI",
    }
    mention_text = mention_map.get(tool_slug) or PROVIDER_DISPLAY.get(icon_slug, ("CLI", "@CLI"))[1]
    mention_bg, mention_fg = _mention_colors(accent_rgb)

    f_bot = _load_font(_SANS_BOLD_FONTS, 28)
    f_app = _load_font(_SANS_BOLD_FONTS, 17)
    f_time = _load_font(_SANS_REG_FONTS, 21)
    f_sub = _load_font(_SANS_REG_FONTS, 21)
    f_title = _load_font(_SANS_BOLD_FONTS, 38)
    f_meta_lbl = _load_font(_SANS_BOLD_FONTS, 22)
    f_meta_val = _load_font(_SANS_REG_FONTS, 21)
    f_ver = _load_font(_SANS_BOLD_FONTS, 22)
    f_body = _load_font(_SANS_REG_FONTS, 23)
    f_body_bold = _load_font(_SANS_BOLD_FONTS, 23)
    f_code = _load_font(_MONO_BOLD_FONTS, 20)
    f_foot = _load_font(_SANS_BOLD_FONTS, 22)

    iso_ts = str(item.get("updated_at") or item.get("detected_at") or item.get("observed_at") or "")
    ts_short = _fmt_hhmm_utc(iso_ts)
    ts_full = _fmt_utc_compact(iso_ts)
    title_txt = str(item.get("insights_title") or item.get("title") or "New CLI Insights").strip()
    ver_trans = str(item.get("build_transition") or item.get("new_version") or "").replace("->", "→").strip()

    outer_pad_x, outer_pad_y = 36, 28
    avatar_sz = 58
    embed_x0 = outer_pad_x + avatar_sz + 18
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 72
    inner_lx = embed_x0 + 36
    inner_rx = embed_x1 - 34
    bullet_x = inner_lx + 24
    bullet_max_w = inner_rx - bullet_x

    # Measure wrapped bullets first so card height fits perfectly with zero truncation
    probe_img = Image.new("RGB", (10, 10), BG_OUTER)
    probe_draw = ImageDraw.Draw(probe_img)
    laid_out: List[List[List[Tuple[str, str, int]]]] = []
    line_h = 36
    bullet_gap = 18
    total_bullets_h = 0

    for ins in insights:
        topic = str(ins.get("topic") or "").strip()
        body = str(ins.get("text") or "").strip()
        full_md = f"**{topic}:** {body}" if topic else body
        toks = _tokenize_rich_markdown(full_md)
        lines = _layout_rich_lines(probe_draw, toks, bullet_max_w, f_body, f_body_bold, f_code)
        laid_out.append(lines)
        total_bullets_h += len(lines) * line_h + bullet_gap

    header_block_h = 178 if ver_trans else 138
    footer_h = 66
    embed_h = header_block_h + total_bullets_h + 24 + footer_h
    H = max(MIN_H, embed_y0 + embed_h + outer_pad_y)
    embed_y1 = H - outer_pad_y
    y_footer = embed_y1 - footer_h

    base = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(base)

    # Top Discord bot header
    avatar = _make_sw_square(avatar_sz, circular=True)
    base.paste(avatar, (outer_pad_x, outer_pad_y), avatar)

    hx, hy = embed_x0, outer_pad_y + 18
    hx += _draw_vcenter_text(draw, hx, hy, "Stats Wire Model Tracker", f_bot, (242, 243, 245)) + 12
    w_app, _ = _draw_pill(draw, hx, hy - 14, "APP", f_app, text_fill=(255, 255, 255), bg_fill=DISCORD_BLURPLE, pad_x=9, radius=6, fixed_h=28)
    hx += w_app + 12
    _draw_vcenter_text(draw, hx, hy, ts_short, f_time, (148, 155, 164))

    sub_y = outer_pad_y + 49
    w_m, _ = _draw_pill(draw, embed_x0, sub_y - 13, mention_text, f_time, text_fill=mention_fg, bg_fill=mention_bg, pad_x=10, radius=6, fixed_h=28)
    _draw_vcenter_text(draw, embed_x0 + w_m + 10, sub_y + 1, "—  CLI Insights", f_sub, (181, 186, 193))

    # Inner Discord embed card + left accent stripe
    draw.rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2)
    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255)
    stripe_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe_layer).rectangle([embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*accent_rgb, 255))
    stripe_layer.putalpha(Image.composite(stripe_layer.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe_layer).convert("RGB")
    draw = ImageDraw.Draw(base)

    # Right-side official logo
    logo_sz = 128
    logo = _make_provider_badge(icon_slug, accent_rgb, size=logo_sz)
    logo_x = inner_rx - logo_sz
    logo_y = embed_y0 + 28
    base.paste(logo, (logo_x, logo_y), logo)

    # Title + Discovered + Version rows
    title_max_w = max(240, logo_x - inner_lx - 24)
    draw.text((inner_lx, embed_y0 + 26), _truncate(title_txt, f_title, title_max_w, draw), font=f_title, fill=LINK_BLUE)

    meta_y = embed_y0 + 94
    mx = inner_lx
    mx += _draw_vcenter_text(draw, mx, meta_y, "Discovered:", f_meta_lbl, (235, 237, 240)) + 12
    _draw_pill(draw, mx, meta_y - 16, ts_full, f_meta_val, text_fill=(218, 222, 229), bg_fill=BG_PILL, border_fill=BD_PILL, pad_x=11, radius=7, fixed_h=32)

    if ver_trans:
        ver_y = meta_y + 42
        vx = inner_lx
        vx += _draw_vcenter_text(draw, vx, ver_y, "Version:", f_meta_lbl, (235, 237, 240)) + 12
        _draw_vcenter_text(draw, vx, ver_y, ver_trans, f_ver, (242, 243, 245))

    # Rich-formatted insight bullets
    cur_y = embed_y0 + header_block_h + 12
    for lines in laid_out:
        # Bullet dot aligned to first line center
        dot_y = cur_y + line_h // 2
        draw.ellipse([inner_lx + 3, dot_y - 4, inner_lx + 11, dot_y + 4], fill=(219, 222, 225))
        for line in lines:
            cx = bullet_x
            cy = cur_y + line_h // 2
            baseline_y = cur_y + 26
            prev_kind = ""
            for kind, val, tw in line:
                if prev_kind and (kind == "code" or prev_kind == "code"):
                    cx += 4
                if kind == "code":
                    _draw_pill(
                        draw,
                        cx,
                        cy - 14,
                        val,
                        f_code,
                        text_fill=(229, 231, 235),
                        bg_fill=BG_PILL,
                        border_fill=BD_PILL,
                        pad_x=8,
                        radius=6,
                        fixed_h=28,
                    )
                    cx += tw
                elif kind == "bold":
                    draw.text((cx, baseline_y), val, font=f_body_bold, fill=(245, 247, 250), anchor="ls")
                    cx += tw
                else:
                    draw.text((cx, baseline_y), val, font=f_body, fill=(209, 213, 219), anchor="ls")
                    cx += tw
                prev_kind = kind
            cur_y += line_h
        cur_y += bullet_gap

    # Footer
    draw.line([(inner_lx, y_footer), (inner_rx, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(32, circular=True)
    fy_c = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy_c - 16), sw)
    fx = inner_lx + 42
    fx += _draw_vcenter_text(draw, fx, fy_c, "Developed by ", f_foot, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, "@StatsWire", f_foot, LINK_BLUE)
    fx += _draw_vcenter_text(draw, fx, fy_c, " on X · Join Discord: ", f_foot, (181, 186, 193))
    _draw_vcenter_text(draw, fx, fy_c, DISCORD_INVITE_SHORT, f_foot, LINK_BLUE)

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def _render_billing_pricing_card_png(item: Dict[str, Any]) -> Optional[bytes]:
    """Render a dedicated, low-text 1200px @StatsWire Cloud Billing Pricing PNG card."""
    if Image is None or ImageDraw is None or ImageFont is None:
        return None

    W = 1200
    MIN_H = 600
    BG_OUTER = (26, 27, 30)
    BG_EMBED = (35, 36, 40)
    BD_EMBED = (49, 51, 56)
    BG_PILL = (24, 25, 28)
    BD_PILL = (62, 66, 75)
    LINK_BLUE = (122, 162, 247)
    DISCORD_BLURPLE = (88, 101, 242)

    slug = str(item.get("provider_slug") or "google").lower().strip()
    default_disp, default_mention = PROVIDER_DISPLAY.get(slug, (str(item.get("provider_name") or "Google").strip(), "@Google"))
    prov_display = default_disp if slug in PROVIDER_DISPLAY else (str(item.get("provider_name") or "").strip() or default_disp)
    mention_text = default_mention if slug in PROVIDER_DISPLAY else f"@{re.sub(r'[^A-Za-z0-9._-]', '', prov_display) or 'Google'}"
    accent_rgb = PROVIDER_PALETTE.get(slug, (_parse_hex_rgb(str(item.get("accent_color") or "#eab308")), ""))[0]
    mention_bg, mention_fg = _mention_colors(accent_rgb)

    f_bot = _load_font(_SANS_BOLD_FONTS, 28)
    f_app = _load_font(_SANS_BOLD_FONTS, 17)
    f_time = _load_font(_SANS_REG_FONTS, 21)
    f_sub = _load_font(_SANS_REG_FONTS, 21)
    f_headline = _load_font(_SANS_BOLD_FONTS, 44)
    f_meta_lbl = _load_font(_SANS_BOLD_FONTS, 21)
    f_meta_val = _load_font(_SANS_REG_FONTS, 20)
    f_model = _load_font(_SANS_BOLD_FONTS, 34)
    f_body = _load_font(_SANS_REG_FONTS, 23)
    f_body_bold = _load_font(_SANS_BOLD_FONTS, 23)
    f_code = _load_font(_MONO_BOLD_FONTS, 20)
    f_note = _load_font(_SANS_REG_FONTS, 19)
    f_foot = _load_font(_SANS_BOLD_FONTS, 22)

    iso_ts = str(item.get("updated_at") or item.get("detected_at") or item.get("observed_at") or "")
    ts_short = _fmt_hhmm_utc(iso_ts)
    ts_full = _fmt_utc_compact(iso_ts)

    bp = item.get("billing_pricing") if isinstance(item.get("billing_pricing"), dict) else {}
    total_skus = int(bp.get("total_skus") or 0)
    svc_lbl = str(bp.get("services_label") or "Google Cloud").strip()
    catalog_pill = f"{total_skus} SKUs · {svc_lbl}" if total_skus else svc_lbl

    raw_models = item.get("models") or []
    model_name = str(item.get("title") or "").strip()
    if not model_name or "spotted in google cloud" in model_name.lower():
        first_m = raw_models[0] if raw_models and isinstance(raw_models[0], dict) else {}
        model_name = re.sub(r"\s*\([^)]*SKUs?\)\s*$", "", str(first_m.get("name") or first_m.get("id") or "Cloud Model"), flags=re.I).strip()
    headline = f"{prov_display} Billing Listing"

    pricing_rows = [r for r in (bp.get("rows") or [])[:3] if isinstance(r, dict) and r.get("text")]

    outer_pad_x, outer_pad_y = 36, 28
    avatar_sz = 58
    embed_x0 = outer_pad_x + avatar_sz + 18
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 72
    inner_lx = embed_x0 + 36
    inner_rx = embed_x1 - 34
    bullet_x = inner_lx + 22
    bullet_max_w = inner_rx - bullet_x

    probe_img = Image.new("RGB", (10, 10), BG_OUTER)
    probe_draw = ImageDraw.Draw(probe_img)
    laid_out: List[List[List[Tuple[str, str, int]]]] = []
    line_h = 36
    row_gap = 14
    total_rows_h = 0
    for r in pricing_rows:
        lbl = str(r.get("label") or "").strip()
        txt = str(r.get("text") or "").strip()
        md = f"**{lbl}:** {txt}" if lbl else txt
        toks = _tokenize_rich_markdown(md)
        lines = _layout_rich_lines(probe_draw, toks, bullet_max_w, f_body, f_body_bold, f_code)
        laid_out.append(lines)
        total_rows_h += len(lines) * line_h + row_gap

    header_block_h = 198
    note_h = 38
    footer_h = 66
    embed_h = header_block_h + total_rows_h + note_h + 18 + footer_h
    H = max(MIN_H, embed_y0 + embed_h + outer_pad_y)
    embed_y1 = H - outer_pad_y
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

    sub_y = outer_pad_y + 49
    w_m, _ = _draw_pill(draw, embed_x0, sub_y - 13, mention_text, f_time, text_fill=mention_fg, bg_fill=mention_bg, pad_x=10, radius=6, fixed_h=28)
    _draw_vcenter_text(draw, embed_x0 + w_m + 10, sub_y + 1, f"—  {headline}", f_sub, (181, 186, 193))

    # Inner embed card + left accent stripe
    draw.rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2)
    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle([embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255)
    stripe_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe_layer).rectangle([embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*accent_rgb, 255))
    stripe_layer.putalpha(Image.composite(stripe_layer.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe_layer).convert("RGB")
    draw = ImageDraw.Draw(base)

    # Right-side official logo
    logo_sz = 132
    logo = _make_provider_badge(slug, accent_rgb, size=logo_sz)
    logo_x = inner_rx - logo_sz
    logo_y = embed_y0 + 28
    base.paste(logo, (logo_x, logo_y), logo)

    # Bold white headline + Discovered & Catalog pills + Link-blue Model Name
    title_max_w = max(240, logo_x - inner_lx - 24)
    draw.text((inner_lx, embed_y0 + 26), _truncate(headline, f_headline, title_max_w, draw), font=f_headline, fill=(255, 255, 255))

    meta_y = embed_y0 + 102
    mx = inner_lx
    mx += _draw_vcenter_text(draw, mx, meta_y, "Discovered:", f_meta_lbl, (235, 237, 240)) + 12
    w_ts, _ = _draw_pill(draw, mx, meta_y - 16, ts_full, f_meta_val, text_fill=(218, 222, 229), bg_fill=BG_PILL, border_fill=BD_PILL, pad_x=11, radius=7, fixed_h=32)
    mx += w_ts + 10
    max_cat_w = max(120, logo_x - mx - 18)
    cat_fit = _truncate(catalog_pill, f_meta_val, max_cat_w - 22, draw)
    _draw_pill(draw, mx, meta_y - 16, cat_fit, f_meta_val, text_fill=(218, 222, 229), bg_fill=BG_PILL, border_fill=BD_PILL, pad_x=11, radius=7, fixed_h=32)

    # Model bullet in crisp link-blue
    model_y = embed_y0 + 156
    draw.ellipse([inner_lx + 2, model_y - 5, inner_lx + 12, model_y + 5], fill=(242, 243, 245))
    _draw_vcenter_text(draw, inner_lx + 24, model_y, _truncate(model_name, f_model, title_max_w, draw), f_model, LINK_BLUE)

    # Clean pricing rows
    cur_y = embed_y0 + header_block_h + 6
    for lines in laid_out:
        dot_y = cur_y + line_h // 2
        draw.ellipse([inner_lx + 3, dot_y - 4, inner_lx + 11, dot_y + 4], fill=(148, 163, 184))
        for line in lines:
            cx = bullet_x
            cy = cur_y + line_h // 2
            baseline_y = cur_y + 26
            prev_kind = ""
            for kind, val, tw in line:
                if prev_kind and (kind == "code" or prev_kind == "code"):
                    cx += 4
                if kind == "code":
                    _draw_pill(
                        draw,
                        cx,
                        cy - 14,
                        val,
                        f_code,
                        text_fill=(236, 240, 246),
                        bg_fill=BG_PILL,
                        border_fill=BD_PILL,
                        pad_x=8,
                        radius=6,
                        fixed_h=28,
                    )
                    cx += tw
                elif kind == "bold":
                    draw.text((cx, baseline_y), val, font=f_body_bold, fill=(245, 247, 250), anchor="ls")
                    cx += tw
                else:
                    draw.text((cx, baseline_y), val, font=f_body, fill=(209, 213, 219), anchor="ls")
                    cx += tw
                prev_kind = kind
            cur_y += line_h
        cur_y += row_gap

    # Quiet single-line disclaimer
    note_y = y_footer - 26
    _draw_vcenter_text(draw, inner_lx, note_y, "Billing listing only; public API access unconfirmed.", f_note, (132, 140, 152))

    # Footer
    draw.line([(inner_lx, y_footer), (inner_rx, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(32, circular=True)
    fy = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy - 16), sw)
    fx = inner_lx + 44
    fx += _draw_vcenter_text(draw, fx, fy, "Developed by ", f_foot, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy, "@StatsWire", f_foot, LINK_BLUE)
    fx += _draw_vcenter_text(draw, fx, fy, " on X · Join Discord: ", f_foot, (181, 186, 193))
    _draw_vcenter_text(draw, fx, fy, DISCORD_INVITE_SHORT, f_foot, LINK_BLUE)

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def render_alert_card_png(item: Dict[str, Any]) -> Optional[bytes]:
    """Render an authentic live-drop Discord-tracker @StatsWire PNG alert card.

    Sized at 1200x630 (1.90:1) minimum — strictly inside X's 2:1..3:4 uncropped feed
    window and Discord's 2x Retina embed specification — expanding vertically only when
    5+ models require extra rows (capped well inside X's uncropped portrait limit).
    """
    if Image is None or ImageDraw is None or ImageFont is None:
        return None
    if item.get("leaderboard_top20"):
        return _render_leaderboard_card_png(item)
    if item.get("cli_insights"):
        return _render_cli_insights_card_png(item)
    if item.get("is_billing") or item.get("scanner") == "cloud-billing":
        return _render_billing_pricing_card_png(item)

    W = 1200
    MIN_H = 630
    slug = str(item.get("provider_slug") or "opensource").lower().strip()
    default_disp, default_mention = PROVIDER_DISPLAY.get(slug, (str(item.get("provider_name") or "AI").strip(), "@Models"))
    raw_prov = str(item.get("provider_name") or "").strip()
    if raw_prov.lower() in ("ai model identifiers", "multi-provider", "unknown"):
        raw_prov = "AI"
    prov_display = default_disp if slug in PROVIDER_DISPLAY else (raw_prov or default_disp)
    mention_text = default_mention if slug in PROVIDER_DISPLAY else f"@{re.sub(r'[^A-Za-z0-9._-]', '', prov_display) or 'Models'}"

    accent_rgb = PROVIDER_PALETTE.get(slug, (_parse_hex_rgb(str(item.get("accent_color") or "")), ""))[0]

    kind = str(item.get("kind") or "").lower().strip()
    if not kind:
        if item.get("intelligence"):
            kind = "registry" if item.get("event_label") == "Registry update" else "unverified"
        else:
            kind = "leak"

    title = str(item.get("title") or item.get("family") or "").strip()
    from tracker.stories import active_source

    first_source = active_source(item).get("label") or str(item.get("first_source") or item.get("build_label") or "")
    pricing = str(item.get("pricing") or "").strip()
    iso_ts = str(item.get("updated_at") or item.get("detected_at") or item.get("observed_at") or "")
    ts_full = _fmt_utc_compact(iso_ts)
    ts_short = _fmt_hhmm_utc(iso_ts)

    # Collect model IDs + detect Arena checkpoint metadata. PNG bullets use
    # humanized display labels for clean IDs; raw IDs stay in Discord text.
    from tracker.stories import displayed_models
    raw_models = displayed_models(item)
    ckpt_items = [m for m in raw_models if isinstance(m, dict) and m.get("uuid")]
    is_ckpt = bool(ckpt_items)

    seen_m = set()
    model_ids: List[str] = []
    for m in raw_models:
        if not isinstance(m, dict):
            continue
        mid = str(m.get("id") or m.get("name") or "").strip()
        if mid and mid.lower() not in seen_m:
            seen_m.add(mid.lower())
            model_ids.append(
                _display_model_id(mid, str(m.get("name") or ""), item=item, is_checkpoint=is_ckpt)
            )
    if not model_ids:
        model_ids = [title or "new-model"]

    # Extra terse bullet notes (Account-visible, Context, Input/Output Modalities, Pricing, Arena UUIDs)
    extra_notes: List[str] = []
    for note in (item.get("card_notes") or []):
        if str(note).strip() and str(note).strip() not in extra_notes:
            extra_notes.append(str(note).strip())
    if item.get("pulled_from_api") and not any("pulled" in n.lower() for n in extra_notes):
        extra_notes.insert(0, "Pulled from account-visible API.")
    elif item.get("account_visible") and not any("account-visible" in n.lower() for n in extra_notes):
        extra_notes.insert(0, "Account-visible listing.")
    if is_ckpt:
        first_ck = ckpt_items[0]
        if first_ck.get("uuid"):
            extra_notes.append(f"UUID: {first_ck['uuid']}")
        if first_ck.get("minted_at"):
            extra_notes.append(f"Minted: {first_ck['minted_at']}")
        if first_ck.get("prev_uuid"):
            extra_notes.append(f"Prev UUID: {first_ck['prev_uuid']}")
    else:
        ctx_len = int(item.get("context_length") or 0)
        in_mods = [str(x).title() for x in (item.get("input_modalities") or []) if str(x).strip()]
        out_mods = [str(x).title() for x in (item.get("output_modalities") or []) if str(x).strip()]
        spec_parts: List[str] = []
        if ctx_len > 0 and not any("context:" in n.lower() for n in extra_notes):
            spec_parts.append(f"Context: {ctx_len:,}")
        if pricing and not any("pricing:" in n.lower() for n in extra_notes):
            spec_parts.append(f"Pricing: {pricing.split(',')[0].strip()}")
        if spec_parts:
            extra_notes.append("  ·  ".join(spec_parts))
        if in_mods or out_mods:
            mod_parts: List[str] = []
            if in_mods:
                mod_parts.append(f"Input: {', '.join(in_mods)}")
            if out_mods:
                mod_parts.append(f"Output: {', '.join(out_mods)}")
            extra_notes.append("  ·  ".join(mod_parts))

    headline = resolve_card_headline(item)
    use_gemini_spark = slug == "google"

    # Retina-scaled fonts for 1200x630 (bold & crisp on mobile X feeds & Discord embeds)
    f_bot = _load_font(_SANS_BOLD_FONTS, 30)
    f_app = _load_font(_SANS_BOLD_FONTS, 18)
    f_time = _load_font(_SANS_REG_FONTS, 23)
    f_mention = _load_font(_SANS_BOLD_FONTS, 25)
    f_ping_sub = _load_font(_SANS_REG_FONTS, 25)
    f_head = _load_font(_SANS_BOLD_FONTS, 58)
    f_disc_b = _load_font(_SANS_BOLD_FONTS, 24)
    f_disc_pill = _load_font(_SANS_REG_FONTS, 22)
    if len(model_ids) <= 2:
        m_size = 42
    elif len(model_ids) == 3:
        m_size = 36
    elif len(model_ids) == 4:
        m_size = 31
    else:
        m_size = 26
    f_model = _load_font(_SANS_BOLD_FONTS, m_size)
    f_note = _load_font(_SANS_REG_FONTS, 24)
    f_foot = _load_font(_SANS_BOLD_FONTS, 26)

    # Layout geometry for 1200x630 (1.90:1)
    outer_pad_x = 40
    outer_pad_y = 34
    avatar_sz = 72
    embed_x0 = outer_pad_x + avatar_sz + 20
    embed_x1 = W - outer_pad_x
    embed_y0 = outer_pad_y + 100  # clean Discord spacing below bot name + @mention row
    inner_lx = embed_x0 + 40      # after 9px left stripe + 31px pad
    logo_sz = 200
    logo_x = embed_x1 - 40 - logo_sz
    left_col_w = (logo_x - 32) - inner_lx

    use_two_cols = len(model_ids) >= 5
    cols = 2 if use_two_cols else 1
    num_rows = max(1, (len(model_ids) + cols - 1) // cols)
    model_row_h = 46 if use_two_cols else (62 if len(model_ids) <= 2 else (54 if len(model_ids) == 3 else 46))

    # Measure natural height of main content block inside the embed
    show_disc_row = bool(ts_full or first_source)
    head_h = 68
    disc_block_h = 58 if show_disc_row else 14
    models_block_h = num_rows * model_row_h
    notes_block_h = (16 + len(extra_notes[:3]) * 36) if extra_notes else 0
    content_h = head_h + disc_block_h + models_block_h + notes_block_h

    footer_h = 74
    min_embed_y1 = MIN_H - outer_pad_y
    min_body_h = max(content_h + 64, logo_sz + 64)
    embed_y1 = max(embed_y0 + min_body_h + footer_h, min_embed_y1)
    y_footer = embed_y1 - footer_h
    H = embed_y1 + outer_pad_y

    # Vertically center content block inside the embed body above the footer
    body_h = y_footer - embed_y0
    y_head = embed_y0 + max(32, (body_h - content_h) // 2 - 4)
    y_disc = y_head + head_h + 8
    y_models = y_disc + (58 if show_disc_row else 10)
    y_notes = y_models + models_block_h + 14

    # Colors (Authentic Discord dark mode)
    BG_OUTER = (26, 27, 30)       # #1A1B1E Discord chat bg
    BG_EMBED = (35, 36, 40)       # #232428 Discord embed surface
    BD_EMBED = (49, 51, 56)       # #313338 subtle embed edge
    BG_PILL = (24, 25, 28)        # #18191C timestamp pill
    LINK_BLUE = (122, 162, 247)   # #7AA2F7 crisp clickable-feel tracker blue
    DISCORD_BLURPLE = (88, 101, 242)

    base = Image.new("RGB", (W, H), BG_OUTER)
    draw = ImageDraw.Draw(base)

    # 1. Bot Message Header Row
    avatar = _make_sw_square(avatar_sz, circular=True)
    base.paste(avatar, (outer_pad_x, outer_pad_y + 6), avatar)

    hx = embed_x0
    hy = outer_pad_y + 20
    hx += _draw_vcenter_text(draw, hx, hy, "Stats Wire Model Tracker", f_bot, (242, 243, 245)) + 14
    w_app, _ = _draw_pill(
        draw, hx, hy - 15, "APP", f_app,
        text_fill=(255, 255, 255), bg_fill=DISCORD_BLURPLE,
        pad_x=10, radius=6, fixed_h=30
    )
    hx += w_app + 14
    _draw_vcenter_text(draw, hx, hy, ts_short, f_time, (148, 155, 164))

    # Second header line: @Provider mention pill — New <Provider> Model
    mx = embed_x0
    my = outer_pad_y + 49
    m_bg, m_fg = _mention_colors(accent_rgb)
    w_m, _ = _draw_pill(
        draw, mx, my, mention_text, f_mention,
        text_fill=m_fg, bg_fill=m_bg,
        pad_x=12, radius=7, fixed_h=36
    )
    mx += w_m + 14
    _draw_vcenter_text(draw, mx, my + 18, f"—  {headline}", f_ping_sub, (219, 222, 225))

    # 2. Main Embed Card with bold 9px left colored stripe
    draw.rounded_rectangle(
        [embed_x0, embed_y0, embed_x1, embed_y1],
        radius=18, fill=BG_EMBED, outline=BD_EMBED, width=2
    )

    embed_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(embed_mask).rounded_rectangle(
        [embed_x0, embed_y0, embed_x1, embed_y1], radius=18, fill=255
    )
    stripe_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(stripe_layer).rectangle(
        [embed_x0, embed_y0, embed_x0 + 9, embed_y1], fill=(*accent_rgb, 255)
    )
    stripe_layer.putalpha(Image.composite(stripe_layer.split()[3], Image.new("L", (W, H), 0), embed_mask))
    base = Image.alpha_composite(base.convert("RGBA"), stripe_layer).convert("RGB")
    draw = ImageDraw.Draw(base)

    # 3. Floating Authentic Provider Logo on the RIGHT (vertically centered in embed body)
    logo_img = _make_provider_badge(slug, accent_rgb, size=logo_sz, use_gemini_spark=use_gemini_spark)
    logo_y = embed_y0 + max(28, (body_h - logo_sz) // 2)
    base.paste(logo_img, (logo_x, logo_y), logo_img)

    # 4. Bold Drop Alert Headline
    head_txt = _truncate(headline, f_head, left_col_w, draw)
    draw.text((inner_lx, y_head), head_txt, font=f_head, fill=(255, 255, 255))

    # 5. Discovered timestamp pill + crisp source badge
    if show_disc_row:
        dx = inner_lx
        cy_d = y_disc + 20
        dx += _draw_vcenter_text(draw, dx, cy_d, "Discovered:", f_disc_b, (219, 222, 225)) + 12
        w_ts, _ = _draw_pill(
            draw, dx, y_disc + 1, ts_full, f_disc_pill,
            text_fill=(219, 222, 225), bg_fill=BG_PILL, border_fill=(56, 59, 66),
            pad_x=14, radius=8, fixed_h=38, max_w=340
        )
        dx += w_ts + 10
        if first_source:
            rem_w = (logo_x - 24) - dx
            if rem_w >= 110:
                _draw_pill(
                    draw, dx, y_disc + 1, first_source, f_disc_pill,
                    text_fill=(181, 186, 193), bg_fill=BG_PILL, border_fill=(56, 59, 66),
                    pad_x=14, radius=8, fixed_h=38, max_w=rem_w
                )

    # 6. Raw Model ID Bullet List (the drop signal!)
    if use_two_cols:
        full_w = (embed_x1 - 40) - inner_lx
        col_gap = 24
        for idx, mid in enumerate(model_ids):
            col = 1 if idx >= num_rows else 0
            row = idx % num_rows
            py = y_models + row * model_row_h
            row_w = left_col_w if py < (logo_y + logo_sz + 10) else full_w
            col_w = (row_w - col_gap) // 2
            bx = inner_lx + col * (col_w + col_gap)
            cy_m = py + model_row_h // 2
            draw.ellipse([bx, cy_m - 5, bx + 10, cy_m + 5], fill=(219, 222, 225))
            txt_m = _truncate(mid, f_model, max(100, col_w - 26), draw)
            _draw_vcenter_text(draw, bx + 22, cy_m, txt_m, f_model, LINK_BLUE if idx == 0 else (235, 237, 240))
    else:
        dot_r = 7 if m_size >= 38 else 6
        for idx, mid in enumerate(model_ids):
            py = y_models + idx * model_row_h
            cy_m = py + model_row_h // 2
            avail_w = left_col_w if py < (logo_y + logo_sz + 10) else ((embed_x1 - 40) - inner_lx)
            draw.ellipse([inner_lx, cy_m - dot_r, inner_lx + dot_r * 2, cy_m + dot_r], fill=(219, 222, 225))
            txt_m = _truncate(mid, f_model, max(120, avail_w - (dot_r * 2 + 18)), draw)
            _draw_vcenter_text(draw, inner_lx + dot_r * 2 + 16, cy_m, txt_m, f_model, LINK_BLUE)

    # 7. Optional terse spec/metadata notes (e.g., Pricing, UUID, Context)
    if extra_notes:
        ny = y_notes + 4
        for note in extra_notes[:3]:
            avail_w = left_col_w if ny < (logo_y + logo_sz + 10) else ((embed_x1 - 40) - inner_lx)
            draw.text((inner_lx, ny), _truncate(note, f_note, avail_w, draw), font=f_note, fill=(181, 186, 193))
            ny += 36

    # 8. Compact Authentic Bot Footer with subtle top hairline
    draw.line([(inner_lx, y_footer), (embed_x1 - 40, y_footer)], fill=(48, 50, 56), width=1)
    sw = _make_sw_square(36, circular=True)
    fy_c = y_footer + footer_h // 2
    base.paste(sw, (inner_lx, fy_c - 18), sw)
    fx = inner_lx + 48
    f_foot_draw = f_foot
    full_foot_txt = f"Developed by @StatsWire on X · Join Discord: {DISCORD_INVITE_SHORT}"
    max_foot_w = (embed_x1 - 40) - fx
    if draw.textlength(full_foot_txt, font=f_foot_draw) > max_foot_w:
        f_foot_draw = _load_font(_SANS_BOLD_FONTS, 22)
    fx += _draw_vcenter_text(draw, fx, fy_c, "Developed by ", f_foot_draw, (181, 186, 193))
    fx += _draw_vcenter_text(draw, fx, fy_c, "@StatsWire", f_foot_draw, LINK_BLUE)
    fx += _draw_vcenter_text(draw, fx, fy_c, " on X · Join Discord: ", f_foot_draw, (181, 186, 193))
    _draw_vcenter_text(draw, fx, fy_c, DISCORD_INVITE_SHORT, f_foot_draw, LINK_BLUE)

    buf = io.BytesIO()
    base.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def card_filename(item: Dict[str, Any]) -> str:
    """Return a clean Discord-safe attachment filename for a story or card."""
    raw = str(item.get("group") or item.get("title") or item.get("family") or item.get("id") or "model-card")
    slug = re.sub(r"[^a-z0-9-]+", "-", raw.lower()).strip("-")[:48] or "model"
    return f"statswire-{slug}.png"
