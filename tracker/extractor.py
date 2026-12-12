"""Binary & bundle string extraction, ELF64 .rodata Range slicing, and model grammar cleaning."""

from __future__ import annotations

import hashlib
import pathlib
import re
import struct
import urllib.request
from typing import Dict, List, Optional, Set

CACHE_DIR = pathlib.Path(__file__).resolve().parent.parent / ".cache"

# Valid hyphen-separated tokens that can appear in compiled-in model identifiers.
# Used to strip trailing neighbor strings from Go's length-sorted .rodata string table.
VALID_MODEL_TOKENS: Set[str] = {
    # Tiers & sizes
    "pro", "flash", "ultra", "lite", "mini", "nano", "max", "high", "xhigh", "medium", "low", "minimal",
    "extra", "plus", "base", "small", "large", "huge", "tiny", "micro", "super",
    # Lifecycle & channels
    "preview", "exp", "experimental", "latest", "beta", "alpha", "rc", "nightly",
    "stable", "instant", "spark", "001", "002", "003", "v1", "v2", "v3", "v4", "r1", "r2",
    # Capabilities & modalities
    "thinking", "reasoning", "non", "fast", "turbo", "instruct", "chat", "vision",
    "audio", "realtime", "tts", "stt", "image", "video", "voice", "imagine", "coder", "code",
    "robotics", "omni", "search", "live", "native", "embed", "embedding", "multi", "agent", "build", "composer",
    "edit", "inpaint", "transcribe", "guard", "reward", "vl", "moe", "deep", "research",
    "extended", "spicy", "music", "speech",
    # Family code-names, noble gases, periodic table elements & series (Hydrogen, Helix, Argon, Carbon, Fable, etc.)
    "hydrogen", "helix", "argon", "helium", "neon", "krypton", "xenon", "radon",
    "carbon", "lithium", "beryllium", "boron", "nitrogen", "oxygen", "fluorine", "sodium", "magnesium",
    "aluminum", "silicon", "phosphorus", "sulfur", "chlorine", "cobalt", "titanium", "zirconium", "gluon",
    "fable", "opus", "sonnet", "haiku", "mythos", "fennec", "capybara", "orion", "strawberry", "behemoth",
    "donut", "onigiri", "odango", "honeycomb", "marshmallow", "melon", "eap",
    "astra", "sol", "luna", "terra", "sunburst", "flare", "daybreak", "rosalind", "heisenberg", "glacier", "arcanine",
    "cactus", "kraken", "marigold", "saffron", "opera",
    "blue", "red", "translate",
    "aurora", "vega", "stella", "eclipse", "sirius", "hyperion", "titan", "atlas",
    "solaris", "nebula", "cosmos", "nova", "apex", "zenith", "horizon", "pegasus",
    "maas", "tiered", "customtools", "windsurf", "debug", "clip", "er", "oss",
    "banana", "jarvis", "sc", "1p", "thoughts", "nemotron", "pixtral", "codestral",
    "ministral", "magistral", "devstral", "voxtral", "command", "aya", "solar",
    "jamba", "hermes", "mercury", "kimi", "k3", "glm", "minimax", "mimo", "step",
    "mai", "muse", "wonder", "ember", "glimmer", "lightning", "swe", "obsidian", "theia", "slate",
    "seedance", "seedream", "magi", "pixverse", "vidu",
    # Internal Google ACP / Teamfood / Discovery Doc tokens
    "teamfood", "tf", "barium", "discovery", "math", "cyber", "permissive",
    "router", "latency", "benchmark", "disabled", "bon", "le", "concise",
    "visibles", "final", "response", "di", "v7", "mode", "a", "b", "c", "g", "r",
}

_TOKENS_BY_LEN: List[str] = sorted(VALID_MODEL_TOKENS, key=len, reverse=True)

EXCLUDED_EXACT: Set[str] = {
    "gemini-api",
    "gemini-cli",
    "gemini-plugin",
    "gemini-extension",
    "gemini-edit-images",
    "gemini-edit-image",
    "gemini-enterprise-agent",
    "gemini-enterprise-agent-platform",
    "gemini-robotics",
    "gemini-for",
    "gemini-google-teamfood",
    "gemini-teams",
    "gemini-5h",
    "gemini-weekly",
    "gemini-2",
    "gemini-3",
    "gemini-4",
    "claude-plugin",
    "claude-code",
    "claude-sdk",
    "claude-sonnet",
    "claude-opus",
    "claude-haiku",
    "claude-fable",
    "claude-mythos",
    "claude-tag",
    "gpt-oss",
    "gpt-image",
    "gpt-live",
    "gpt-realtime",
    "gpt-4",
    "gpt-5",
    "grok-3",
    "grok-4",
}


DOCKER_INFRA_TOKEN_RE = re.compile(
    r"^(?:"
    r"dev|nightly|main|master|latest|stable|edge|release|prod|ci|cd|test|bench|eval|preview|unlabelled|unlabeled|"
    r"rc\d*|v\d+\.\d+(?:\.\d+)*|cu\d+|cuda\d*|rocm\d*|hip\d*|"
    r"h100|h200|b100|b200|b300|gb200|gb300|rubin|blackwell|hopper|ampere|ada|"
    r"mi\d{2,4}x?|tpu\w*|xpu|cpu|gpu|amd64|arm64|x86|linux|ubuntu\d*|py\d+|"
    r"fp8|fp8kv|fp4|fp16|bf16|int4|int8|mxfp4|nvfp4|awq|gptq|gguf|kv|kvcache|"
    r"agentx|disagg|pd|ep\d*|tp\d*|dp\d*|pp\d*|mtp|dspark|eagle\d*|spec|lora|"
    r"sglang|vllm|srt|trt|trtllm|mooncake|aiter|flashinfer|triton|"
    r"202\d{5}|[cg][0-9a-f]{6,12}|(?=[0-9a-f]{7,12}$)(?=.*[a-f])(?=.*\d)[0-9a-f]+"
    r")$",
    re.IGNORECASE,
)


def docker_tag_core(tag: str) -> str:
    """Canonical model core of a Docker Hub serving tag.

    Strips infrastructure tokens (arch/CUDA/quant/commit-hash/tooling) so build
    variants of one model converge: `kimi-k31-mc-cu132-d72a8848`,
    `kimi-k31-mc-arm64-cu132-d72a8848` and `kimi-k31-cbadf19` all -> `kimi-k31`;
    `qwen38-fn-gb300-<hash>` -> `qwen38-fn`. Also expands compact `dsv41` prefixes.
    """
    norm_tag = (tag or "").strip().lower().replace("x86_64", "x86").replace("x86-64", "x86")
    raw_tokens = [tok for tok in re.split(r"[-_.:]+", norm_tag) if tok]
    core_tokens: List[str] = []
    for tok in raw_tokens:
        if tok == "mc" or DOCKER_INFRA_TOKEN_RE.match(tok):
            continue
        if re.match(r"^ds(?:v?\d|r\d)", tok):
            core_tokens.append("deepseek-" + tok[2:])
        else:
            core_tokens.append(tok)
    return "-".join(core_tokens)


def is_legacy_model_id(model_id: str) -> bool:
    """Return True if a model ID belongs to a 2024/2025/early-2026 legacy generation and should not trigger leak cards."""
    m = model_id.lower().strip()
    if re.search(r"(?:2023|2024|2025)", m):
        return True
    tail = m.rsplit("/", 1)[-1]
    tail = re.sub(r"^(?:(?:us-gov|us|eu|global|apac|jp|au|[a-z]+)\.)+(?=[a-z])", "", tail)
    legacy_prefixes = (
        "gemini-1.", "gemini-1-", "gemini-2.0", "gemini-2-0", "gemini-2.5", "gemini-2-5",
        "gemini-3.0", "gemini-3-0", "gemini-3.1", "gemini-3-1", "gemini-3-pro", "gemini-3-flash",
        "gemini-pro", "gemini-for",
        "imagen-3", "imagen-4.0", "imagen-4-0",
        "claude-2", "claude-3", "claude-sonnet-4", "claude-opus-4", "claude-haiku-4",
        "gpt-3", "gpt-4",
        "gpt-5p0", "gpt-5p1", "gpt-5p2", "gpt-5p3", "gpt-5p4",
        "gpt-5.0", "gpt-5-0", "gpt-5.1", "gpt-5-1", "gpt-5.2", "gpt-5-2", "gpt-5.3", "gpt-5-3", "gpt-5.4", "gpt-5-4",
        "o1", "o3", "o4-mini",
        "grok-1", "grok-2", "grok-3", "llama-2", "llama-3", "llama3", "dall-e", "dalle",
    )
    placeholder_exact = {
        "gpt-default", "gpt-chat-latest", "mistral-common", "gemini-default", "claude-default",
    }
    for cand in (m, tail):
        if cand in placeholder_exact or cand.endswith("-default"):
            return True
        if cand.startswith(legacy_prefixes) or re.match(r"^gemini-3-[a-z]", cand):
            return True
    return False


def fetch_range(url: str, start: int, end: int, timeout: int = 20) -> bytes:
    """Fetch an inclusive byte range [start, end] from an HTTP server supporting Range requests."""
    req = urllib.request.Request(
        url,
        headers={
            "Range": f"bytes={start}-{end}",
            "User-Agent": "ModelPulse-Tracker/2.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_elf_rodata_slice(url: str, cache_key: Optional[str] = None, max_bytes: int = 4_500_000) -> bytes:
    """
    Extract the string table slice of the .rodata section from a remote ELF64 binary
    using HTTP Range requests (~2.5-4 MB instead of downloading ~190 MB).
    Caches slices locally in .cache/ for instant repeat diffs.
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    key = cache_key or hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    cache_file = CACHE_DIR / f"rodata_{key}.bin"
    if cache_file.exists() and cache_file.stat().st_size > 100_000:
        return cache_file.read_bytes()

    ehdr = fetch_range(url, 0, 63)
    if len(ehdr) < 64 or ehdr[:4] != b"\x7fELF":
        raise ValueError(f"Not a valid ELF64 binary at {url}")

    (e_shoff,) = struct.unpack_from("<Q", ehdr, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ehdr, 58)

    shdrs_len = e_shentsize * e_shnum
    shdrs = fetch_range(url, e_shoff, e_shoff + shdrs_len - 1)

    str_sh_off = e_shstrndx * e_shentsize
    shstr_offset, shstr_size = struct.unpack_from("<QQ", shdrs, str_sh_off + 24)
    shstrtab = fetch_range(url, shstr_offset, shstr_offset + shstr_size - 1)

    rodata_offset = 0
    rodata_size = 0
    for i in range(e_shnum):
        off = i * e_shentsize
        (sh_name,) = struct.unpack_from("<I", shdrs, off)
        sh_offset, sh_size = struct.unpack_from("<QQ", shdrs, off + 24)
        end_idx = shstrtab.find(b"\x00", sh_name)
        sec_name = shstrtab[sh_name:end_idx].decode("ascii", "ignore")
        if sec_name == ".rodata":
            rodata_offset = sh_offset
            rodata_size = sh_size
            break

    if not rodata_offset:
        raise ValueError(f"No .rodata section found in {url}")

    slice_len = min(rodata_size, max_bytes)
    data = fetch_range(url, rodata_offset, rodata_offset + slice_len - 1, timeout=30)
    cache_file.write_bytes(data)
    return data


def clean_go_model_id(raw: str, allow_unknown_tail: bool = False) -> str:
    """
    Clean a raw model identifier extracted from Go's un-delimited .rodata string table
    or minified JS bundles, stripping adjacent neighbor tokens and legacy 2024/2025 IDs.
    allow_unknown_tail keeps an unseen trailing codename (e.g. gemini-4-zirconium) when the
    raw span ended on a real string boundary and the ID already carries a version number.
    """
    raw = raw.strip(".-_ \t\r\n\"'`")
    raw_l = raw.lower()
    if (
        raw_l.startswith(
            (
                "gemini-google-",
                "ws-gemini-",
                "gemini-teams",
                "gemini-plugin",
                "gemini-cli",
                "gemini-extension",
                "gemini-api",
            )
        )
        or re.search(
            r"(?:-wtu(?:[-_]|$)|-5h$|-weekly$|-(?:standard|premium|business|enterprise)-tier(?:$|[-_]))",
            raw_l,
        )
    ):
        return ""
    parts = raw.split("-")
    if len(parts) < 2:
        return ""

    prefix = parts[0].lower()
    second = parts[1].lower()

    if prefix in {
        "gemini", "grok", "qwen", "llama", "lyria", "veo", "imagen", "gemma",
        "kimi", "glm", "minimax", "seedance", "seedream", "magi", "pixverse", "vidu",
    }:
        if not (re.fullmatch(r"[0-9a-z]+(?:\.[0-9a-z]+)?", second) or second in VALID_MODEL_TOKENS):
            return ""
    elif prefix == "claude":
        has_version_after = len(parts) >= 3 and bool(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", parts[2]))
        has_eap_after = len(parts) >= 3 and parts[2].lower().startswith("eap")
        if (
            second not in VALID_MODEL_TOKENS
            and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", second)
            and not ((has_version_after or has_eap_after) and re.fullmatch(r"[a-z]{3,14}", second))
        ):
            return ""
    elif prefix == "gpt":
        if not (
            (re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[a-z]?", second) and not re.fullmatch(r"[56789][0-9]", second))
            or second in {"oss", "image", "audio", "realtime", "live", "daybreak", "rosalind", "aurora", "astra", "sol", "luna", "terra", "marigold", "saffron"}
        ):
            return ""
    elif prefix == "mai":
        if second not in {"code", "voice", "vision", "omni", "1", "2", "3", "4"}:
            return ""
    elif prefix == "composer":
        if not re.fullmatch(r"[2345](?:\.[0-9]+)?", second):
            return ""
    elif prefix in {"cactus", "kraken", "silicon"}:
        if second not in {"low", "medium", "high", "xhigh", "max"}:
            return ""
    elif prefix == "hyperion":
        if second not in {"minimal", "low", "medium", "high", "base"}:
            return ""
    elif prefix == "fable":
        if not re.fullmatch(r"[567](?:\.[0-9]+)?", second):
            return ""
    elif prefix == "muse":
        if re.search(r"(?:free-week|pricing|at-a-glance|first-call|overview|docs)$", raw.lower()):
            return ""

    anthropic_tiers = {"opus", "sonnet", "haiku", "fable", "mythos"}
    out = [prefix, second]
    for tok_idx, tok in enumerate(parts[2:], start=2):
        tok_l = tok.lower()
        if tok_l in anthropic_tiers and (prefix in anthropic_tiers or (prefix == "claude" and second in anthropic_tiers)):
            break
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:[bkm]|_[0-9]+[bkm])?", tok_l):
            out.append(tok_l)
        elif tok_l in VALID_MODEL_TOKENS:
            out.append(tok_l)
        else:
            num_m = re.match(r"^([0-9]+(?:\.[0-9]+)?)[a-z_]", tok_l)
            if num_m:
                out.append(num_m.group(1))
                break
            matched_prefix = None
            for vt in _TOKENS_BY_LEN:
                if len(vt) >= 3 and tok_l.startswith(vt) and len(tok_l) > len(vt):
                    matched_prefix = vt
                    break
            if not matched_prefix and out and out[-1] == "jarvis" and tok_l.startswith("sc") and len(tok_l) > 2:
                matched_prefix = "sc"
            if matched_prefix:
                out.append(matched_prefix)
            elif (
                allow_unknown_tail
                and tok_idx == len(parts) - 1
                and re.fullmatch(r"[a-z]{3,16}", tok_l)
                and any(ch.isdigit() for ch in "".join(out[1:]))
            ):
                out.append(tok_l)
            break

    candidate = "-".join(out).rstrip(".-_")
    if candidate in EXCLUDED_EXACT or len(candidate) < 5 or _TEXT_FILE_SUFFIX_RE.search(candidate):
        return ""
    if len(out) == 2 and re.fullmatch(r"[0-9]", out[1]):
        if not (
            (prefix == "grok" and int(out[1]) >= 5)
            or (prefix == "gpt" and int(out[1]) >= 6)
            or (prefix == "magi" and int(out[1]) >= 2)
        ):
            return ""
    if is_legacy_model_id(candidate):
        return ""
    return candidate


_GENERIC_TIER_STEMS_EX: Set[str] = {
    "font", "text", "size", "padding", "margin", "border", "shadow", "opacity", "priority",
    "severity", "quality", "speed", "volume", "latency", "effort", "reasoning", "thinking",
    "budget", "level", "tier", "mode", "scale", "width", "height", "spacing", "radius",
    "contrast", "brightness", "saturation", "elevation", "density", "confidence", "risk",
    "impact", "urgency", "complexity", "accuracy", "detail", "verbosity", "temperature",
    "frequency", "interval", "timeout", "retry", "limit", "quota", "usage", "cost",
    "memory", "cpu", "gpu", "disk", "network", "bandwidth", "throughput", "pressure",
    "load", "capacity", "threshold", "sensitivity", "resolution", "bitrate", "framerate",
    "compression", "security", "privacy", "logging", "trace", "debug", "warning", "error",
    "extra", "ultra", "super", "very", "auto", "battery", "signal", "wifi", "sound",
    "audio", "video", "image", "power", "charge", "charging", "storage", "zoom", "scroll", "motion",
    "animation",
}
_QUOTED_TIER_RE = re.compile(r'["\']([a-z][a-z0-9]{2,15})-(minimal|low|medium|high|xhigh|max)["\']')


def discover_multi_tier_codenames(text: str) -> Set[str]:
    """Find any bare codename stem appearing as a quoted string across >= 3 reasoning tiers."""
    by_stem: Dict[str, Set[str]] = {}
    for stem, tier in _QUOTED_TIER_RE.findall(text):
        stem_toks = stem.split("-")
        if stem in _GENERIC_TIER_STEMS_EX or stem_toks[0] in _GENERIC_TIER_STEMS_EX:
            continue
        by_stem.setdefault(stem, set()).add(tier)
    out: Set[str] = set()
    for stem, tiers in by_stem.items():
        if len(tiers) >= 3:
            for t in tiers:
                out.add(f"{stem}-{t}")
    return out


def _match_delimiter(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Index of the delimiter matching text[open_idx], skipping strings/comments (best-effort)."""
    depth = 0
    in_str = False
    esc = False
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and i + 1 < len(text) and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = len(text) if nl == -1 else nl
            continue
        if ch == "/" and i + 1 < len(text) and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = len(text) if end == -1 else end + 2
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text) - 1


def _mask_test_contexts(text: str) -> str:
    """Blank test-only regions so fixture model IDs never become sightings.

    Covers Rust `#[cfg(test)]` modules, `#[test]`/`#[tokio::test]` functions, and
    `test_case(...)` macro invocations (e.g. `xai-org/grok-build` picker tests use
    `grok-4.8` purely as a fixture). Production occurrences of the same string
    outside test contexts are preserved (masking is per-region, not per-string).
    """
    if not text:
        return text
    chars = list(text)

    def blank(start: int, end: int) -> None:
        for j in range(max(0, start), min(end, len(chars))):
            if chars[j] != "\n":
                chars[j] = " "

    for m in re.finditer(r"#\[cfg\(test\)\]", text):
        brace = text.find("{", m.end())
        if brace == -1 or not re.search(r"\bmod\b", text[m.end():brace]):
            continue
        blank(m.start(), _match_delimiter(text, brace, "{", "}") + 1)
    for m in re.finditer(r"#\[(?:tokio::)?test(?:\([^\]]*\))?\]", text):
        fm = re.search(r"\bfn\s+\w+", text[m.end():m.end() + 600])
        if not fm:
            continue
        brace = text.find("{", m.end() + fm.end())
        if brace == -1:
            continue
        blank(m.start(), _match_delimiter(text, brace, "{", "}") + 1)
    for m in re.finditer(r"\btest_case\s*\(", text):
        open_idx = text.index("(", m.start())
        blank(m.start(), _match_delimiter(text, open_idx, "(", ")") + 1)
    return "".join(chars)


def extract_models_from_bytes(data: bytes) -> Set[str]:
    """
    Extract all compiled-in or documented frontier model identifiers from binary/text bytes.
    """
    text = _mask_test_contexts(data.decode("ascii", "ignore"))

    split_lookahead = (
        r"(?=(?:"
        r"gemini-[0-9a-z]|"
        r"claude-(?:opus|sonnet|haiku|fable|mythos|[a-z]{3,14}-(?:[0-9]|eap\b))|"
        r"gpt-(?:[56789]|oss|image|audio|realtime|live|daybreak|rosalind|aurora|marigold|saffron)|"
        r"o[56789]-(?:mini|preview|pro|high|low|medium)|"
        r"grok-(?:[3456789]|imagine|voice|build)|"
        r"deepseek-(?:r[2345]|v[4567]|chat|coder|reasoner)|"
        r"qwen[345]?-(?:[0-9]|max|plus|turbo|vl|coder|omni)|"
        r"kimi-(?:k[234]|for-coding)|"
        r"glm-[567]|"
        r"minimax-m[345]|"
        r"llama-[456]|"
        r"lyria-[2345]|"
        r"veo-[2345]|"
        r"imagen-[345]|"
        r"seedance-[2345]|"
        r"seedream-[456]|"
        r"magi-[234]|"
        r"pixverse-[v0-9]|"
        r"vidu-[q0-9]|"
        r"mai-(?:code|[234])|"
        r"astra-cyber|"
        r"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
        r"hyperion-(?:minimal|low|medium|high|base)|"
        r"(?<!gemini-4-)krypton-(?:[abr]|minimal|low|medium|high|xhigh|max|base)|"
        r"(?<!claude-)fable-[567]|"
        r"composer-[2345]|"
        r"muse-(?:spark|wonder|ember|glimmer|image|voice-transcribe)|"
        r"swe-[23]"
        r"))"
    )
    segmented = re.sub(split_lookahead, "\n", text)

    raw_pattern = re.compile(
        r"((?:"
        r"gemini-[0-9a-z][a-z0-9._-]{1,42}|"
        r"claude-(?:opus|sonnet|haiku|fable|mythos|[a-z]{3,14})-[0-9a-z][a-z0-9._-]{0,38}|"
        r"gpt-(?:[56789]|oss|image|audio|realtime|live|daybreak|rosalind|aurora|marigold|saffron)[a-z0-9._-]{0,35}|"
        r"o[56789]-(?:mini|preview|pro)[a-z0-9._-]{0,25}|"
        r"grok-(?:[3456789]|imagine|voice|build)[a-z0-9._-]{0,30}|"
        r"deepseek-(?:r[2345]|v[4567]|chat|coder|reasoner)[a-z0-9._-]{0,30}|"
        r"kimi-(?:k[234]|for-coding)[a-z0-9._-]{0,30}|"
        r"glm-[567][a-z0-9._-]{0,30}|"
        r"minimax-m[345][a-z0-9._-]{0,30}|"
        r"lyria-[2345][a-z0-9._-]{1,30}|"
        r"veo-[2345][a-z0-9._-]{1,30}|"
        r"imagen-[345][a-z0-9._-]{1,30}|"
        r"seedance-[2345][a-z0-9._-]{1,30}|"
        r"seedream-[456][a-z0-9._-]{1,30}|"
        r"magi-[234][a-z0-9._-]{0,25}|"
        r"pixverse-[v0-9][a-z0-9._-]{1,25}|"
        r"vidu-[q0-9][a-z0-9._-]{1,25}|"
        r"mai-(?:code|[234])[a-z0-9._-]{0,25}|"
        r"astra-cyber[a-z0-9._-]{0,25}|"
        r"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
        r"hyperion-(?:minimal|low|medium|high|base)|"
        r"(?<!gemini-4-)krypton-(?:[abr]|minimal|low|medium|high|xhigh|max|base)|"
        r"fable-[567][a-z0-9._-]{0,20}|"
        r"composer-[2345][a-z0-9._-]{0,20}|"
        r"muse-(?:spark|wonder|ember|glimmer|image|voice-transcribe)-(?:\d+(?:\.\d+)+|open)(?:-(?:contributor|fast|mini|pro|preview|latest|exp))?|"
        r"swe-[23][a-z0-9._-]{1,25}"
        r"))"
    )

    models: Set[str] = set()
    for m in raw_pattern.finditer(segmented):
        nxt = segmented[m.end()] if m.end() < len(segmented) else "\n"
        nxt2 = segmented[m.end() + 1] if m.end() + 1 < len(segmented) else ""
        # A space followed by lowercase prose (e.g. "gemini-v4s-jarvis-scgranular trajectory is...")
        # is Go .rodata string-table adjacency, not a real model-ID terminator.
        natural_end = (not re.match(r"[a-z0-9._-]", nxt)) and not (nxt == " " and bool(re.match(r"[a-z]", nxt2)))
        cleaned = clean_go_model_id(m.group(1), allow_unknown_tail=natural_end)
        if cleaned:
            models.add(cleaned)

    models.update(discover_multi_tier_codenames(text))
    return models


# Families whose IDs we track in delimited text (docs, SDK sources, release notes, JS bundles).
_TEXT_FAMILY_PREFIX = (
    r"gemini|gemma|claude|gpt|o[3-9]|grok|deepseek|qwen[0-9.]*|kimi|glm|minimax|llama|"
    r"mistral|magistral|devstral|codestral|ministral|pixtral|voxtral|lyria|veo|imagen|sora|"
    r"codex|composer|mai|nemotron|phi|seedance|seedream|seed|magi|pixverse|vidu|"
    r"hunyuan|ernie|mimo|step|fable|mythos|astra|muse|swe"
)
_TEXT_MODEL_RE = re.compile(
    rf"(?<![A-Za-z0-9_-])((?:{_TEXT_FAMILY_PREFIX})-(?:[a-z0-9][a-z0-9._-]{{1,48}}|[2-9]))(?![A-Za-z0-9_-])"
)
_TEXT_FILE_SUFFIX_RE = re.compile(r"\.(?:js|mjs|cjs|ts|tsx|jsx|md|mdx|json|ya?ml|png|jpe?g|svg|webp|gif|html?|css|py|txt|zip|gz)$")


_DIGITLESS_TEXT_PREFIXES = ("gpt-marigold", "gpt-saffron", "gpt-rosalind", "gpt-daybreak", "gpt-aurora")

_GLUE_FAMILY_RE = re.compile(r"(?:claude|gpt|gemini|grok|llama|qwen|mistral|deepseek|glm|kimi)-")


def _is_glued_model_id(mid: str) -> bool:
    """True for JS-bundle/rodata string-table glue artifacts that fuse two IDs.

    Examples seen live: ``claude-fable-5-2claude-opus-4-5`` (two family IDs in
    one token), ``claude-haiku-5-5us.anthropic.claude-fable-5-1`` (digit-letter
    glue into a dotted routing ID), ``…lean_promptopus_5_prompt_bundle``.
    """
    low = str(mid or "").lower()
    if not low:
        return False
    # Count families in the final path segment only: org names repeat the
    # family ('deepseek-ai/DeepSeek-V4') without being glue.
    tail = low.rsplit("/", 1)[-1]
    if len(_GLUE_FAMILY_RE.findall(tail)) >= 2:
        return True
    if re.search(r"-\d+[a-z]{2,}\.[a-z]", low):
        return True
    if "promptopus" in low or "_prompt_bundle" in low or "lean_prompt" in low:
        return True
    return False


def readable_arch_id(mid: str) -> str:
    """'CohereAsrV2ForConditionalGeneration' -> 'Cohere ASR V2' (vLLM registry classes)."""
    s = str(mid or "").strip()
    if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", s):
        return s
    toks = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", s).split()
    drop = {"for", "conditional", "generation", "causal", "lm", "backbone", "model", "architecture", "arch", "network", "module"}
    caps = {"asr": "ASR", "tts": "TTS", "mlp": "MLP", "cnn": "CNN", "rnn": "RNN", "vl": "VL", "llm": "LLM"}
    kept = [caps.get(t.lower(), t) for t in toks if t.lower() not in drop]
    return " ".join(kept) if kept else s


def extract_models_from_text(text: str) -> Set[str]:
    """
    Extract model IDs from delimited text without a token whitelist, so brand-new
    codenames (e.g. gemini-4-zirconium, claude-opus-6) are caught on first sight.
    """
    models: Set[str] = set()
    text = _mask_test_contexts(text)
    for m in _TEXT_MODEL_RE.finditer(text):
        mid = m.group(1).rstrip(".-_")
        if _TEXT_FILE_SUFFIX_RE.search(mid) or (
            not any(ch.isdigit() for ch in mid)
            and not mid.endswith("-eap")
            and not mid.startswith(_DIGITLESS_TEXT_PREFIXES)
        ):
            continue
        if mid in EXCLUDED_EXACT or len(mid) < 5 or is_legacy_model_id(mid):
            continue
        if _is_glued_model_id(mid):
            continue
        if mid.startswith("muse-") and re.search(r"(?:free-week|pricing|at-a-glance|first-call|overview|docs)$", mid):
            continue
        models.add(mid)
    return models


def humanize_model_id(model_id: str) -> str:
    """
    Convert a model identifier like 'gemini-4-argon-high' or 'claude-fable-5-5'
    into a clean human-readable display name like 'Gemini 4 Argon (High)' or 'Claude Fable 5.5'.
    """
    parts = model_id.split("-")
    if not parts:
        return model_id

    # Drop trailing date (…-12-04-2026) and hash-like (…-cbadf19, …-lgb6a0)
    # segments: build artifacts, not part of the model's name.
    if (
        len(parts) >= 4
        and parts[-3].isdigit()
        and parts[-2].isdigit()
        and len(parts[-1]) == 4
        and parts[-1].isdigit()
    ):
        parts = parts[:-3]
    while len(parts) > 2:
        last = parts[-1]
        if (
            re.fullmatch(r"[0-9a-z]+", last)
            and len(last) >= 6
            and sum(c.isdigit() for c in last) >= 2
            and sum(c.isalpha() for c in last) >= 2
            and not re.fullmatch(r"\d+[bmk]", last)
        ):
            parts = parts[:-1]
            continue
        break

    tier_parentheticals = {"high", "medium", "low", "max"}
    extra_tier = None
    if len(parts) >= 3 and parts[-2] == "extra" and parts[-1] == "low":
        extra_tier = "Extra Low"
        parts = parts[:-2]
    elif len(parts) >= 3 and parts[-1] in tier_parentheticals:
        extra_tier = parts[-1].capitalize()
        parts = parts[:-1]

    if parts[0] == "claude" and len(parts) >= 4 and parts[2].isdigit() and parts[3].isdigit():
        parts = [parts[0], parts[1], f"{parts[2]}.{parts[3]}"] + parts[4:]
    elif parts[0] in {"grok", "gpt"} and len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
        parts = [parts[0], f"{parts[1]}.{parts[2]}"] + parts[3:]

    special_caps = {
        "gpt": "GPT",
        "oss": "OSS",
        "xhigh": "XHigh",
        "maas": "MaaS",
        "tts": "TTS",
        "stt": "STT",
        "vl": "VL",
        "1p": "1P",
        "er": "ER",
        "v1": "v1",
        "v2": "v2",
        "v3": "v3",
        "v4": "V4",
        "r1": "R1",
        "r2": "R2",
        "o5": "o5",
        "k3": "K3",
        "k3.1": "K3.1",
        "glm": "GLM",
        "tf": "TF",
        "bon": "BoN",
        "le": "LE",
        "di": "DI",
        "v7": "v7",
        "acp": "ACP",
        "r": "R",
        "eap": "EAP",
        "mai": "MAI",
        "swe": "SWE",
        "magi": "MAGI",
        "sft": "SFT",
        "seedance": "Seedance",
        "seedream": "Seedream",
        "pixverse": "PixVerse",
    }

    words = []
    for p in parts:
        glued = re.fullmatch(r"([a-z]{3,})(\d+(?:\.\d+)?)([a-z]{3,})", p)
        if glued and p not in special_caps:
            # 'gemma4embedding' -> 'Gemma 4 Embedding'; 'minicpm5xml' -> 'Minicpm 5 XML'
            first, num, tail = glued.groups()
            words.append(special_caps.get(first, first.capitalize()))
            words.append(num)
            words.append({"xml": "XML", "asr": "ASR"}.get(tail, tail.capitalize()))
        elif p.lower() in special_caps:
            words.append(special_caps[p.lower()])
        elif re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[bmk]?", p, re.I):
            words.append(p.upper() if p[-1].isalpha() else p)
        else:
            words.append(p.capitalize())

    base_name = " ".join(words)
    if extra_tier:
        return f"{base_name} ({extra_tier})"
    return base_name


def infer_family_title(model_ids: List[str]) -> str:
    """Infer the headline family name from a list of model IDs."""
    if not model_ids:
        return "New Model Update"

    sorted_ids = sorted(model_ids, key=len)
    shortest = sorted_ids[0]
    stem = re.sub(r"-(?:extra-low|high|medium|low|max|preview|latest|tiered)$", "", shortest)
    parts = stem.split("-")
    if len(parts) >= 4 and parts[-3].isdigit() and parts[-2].isdigit() and len(parts[-1]) == 4 and parts[-1].isdigit():
        parts = parts[:-3]
    while len(parts) > 2:
        last = parts[-1]
        if (
            (len(last) >= 6 and sum(c.isdigit() for c in last) >= 2 and sum(c.isalpha() for c in last) >= 2)
            or (
                len(last) <= 2
                and any(c.isdigit() for c in last)
                and any(c.isalpha() for c in last)
                and not re.fullmatch(r"\d+[bmk]", last, re.I)
            )
        ):
            parts = parts[:-1]
            continue
        break
    return humanize_model_id("-".join(parts))


def infer_provider(model_id: str) -> Dict[str, str]:
    """Return provider metadata (name, slug, accent color) for a model ID."""
    mid = model_id.lower()
    if mid.startswith((
        "gemini", "genie", "lyria", "veo", "imagen", "gemma", "google/", "google-",
        "nano-banana", "paper-volcano", "paper_volcano", "beluga", "narwhal", "harbor-seal", "harbor_seal",
        "gem-pix", "gem_pix", "gempix", "hydrogen-", "helix-", "helium-", "neon-", "cobalt", "snowball",
        "carbon-", "barium-", "argon-", "xenon-", "radon-", "gluon",
        "hyperion-", "hyperion", "alphafold", "alphagenome", "medlm",
        "sonic-blast", "sonic-buzz", "sonic-boom", "sonic-bolt",
    )):
        return {"name": "GOOGLE", "slug": "google", "color": "#38bdf8"}
    if mid.startswith(("claude", "anthropic/", "anthropic-", "sonnet-", "opus-", "haiku-", "fable-", "mythos-", "silicon-", "silicon")):
        return {"name": "ANTHROPIC", "slug": "anthropic", "color": "#f97316"}
    if mid.startswith(("gpt", "codex", "openai/", "openai-", "astra-cyber", "cactus-", "kraken-", "cactus", "kraken")) or re.match(r"^o[1345](?:$|[-_./:])", mid):
        return {"name": "OPENAI", "slug": "openai", "color": "#10b981"}
    if mid.startswith(("mai-", "microsoft/", "microsoft-")):
        return {"name": "MICROSOFT AI", "slug": "microsoft", "color": "#38bdf8"}
    if mid.startswith(("amazon/", "amazon.", "nova-")):
        return {"name": "AMAZON", "slug": "amazon", "color": "#f59e0b"}
    if mid.startswith(("cohere/", "command-", "aya-")):
        return {"name": "COHERE", "slug": "cohere", "color": "#39594d"}
    if mid.startswith(("composer-",)):
        return {"name": "CURSOR", "slug": "cursor", "color": "#94a3b8"}
    if mid.startswith(("qwen", "alibaba/")):
        return {"name": "QWEN · ALIBABA", "slug": "qwen", "color": "#3b82f6"}
    if mid.startswith(("deepseek",)):
        return {"name": "DEEPSEEK", "slug": "deepseek", "color": "#06b6d4"}
    if mid.startswith(("kimi", "moonshot")) or re.match(r"^k3(?:$|[-_./:])", mid):
        return {"name": "MOONSHOT · KIMI", "slug": "kimi", "color": "#6366f1"}
    if mid.startswith(("minimax",)):
        return {"name": "MINIMAX", "slug": "minimax", "color": "#ec4899"}
    if mid.startswith(("glm", "zai", "zhipu", "thudm")):
        return {"name": "Z.AI · ZHIPU GLM", "slug": "zai", "color": "#14b8a6"}
    if mid.startswith(("nvidia/", "nemotron", "cosmos")):
        return {"name": "NVIDIA", "slug": "nvidia", "color": "#84cc16"}
    if mid.startswith(("llama", "meta-llama", "meta/", "muse-")):
        return {"name": "META", "slug": "meta", "color": "#3b82f6"}
    if mid.startswith(("mistral", "ministral", "codestral", "pixtral", "magistral", "voxtral", "timestral")):
        return {"name": "MISTRAL AI", "slug": "mistral", "color": "#f59e0b"}
    if mid.startswith(("grok", "x-ai/", "xai/")):
        return {"name": "XAI", "slug": "xai", "color": "#e2e8f0"}
    if mid.startswith(("seedance", "seedream", "seed-", "bytedance/", "doubao")):
        return {"name": "BYTEDANCE SEED", "slug": "bytedance", "color": "#06b6d4"}
    if mid.startswith(("magi-", "sand-ai/", "sandai/")):
        return {"name": "SAND AI", "slug": "sandai", "color": "#f43f5e"}
    if mid.startswith(("pixverse",)):
        return {"name": "PIXVERSE", "slug": "pixverse", "color": "#a855f7"}
    if mid.startswith(("vidu",)):
        return {"name": "VIDU", "slug": "vidu", "color": "#ec4899"}
    if mid.startswith(("reflection",)):
        return {"name": "REFLECTION AI", "slug": "reflection", "color": "#8b5cf6"}
    # Secondary segment match for container/branch-prefixed tags (e.g. dev-glm53-agentx, nightly-qwen4, rc-deepseek-v4)
    if re.search(r"(?:^|[-_./:])(?:glm-?\d|zai|zhipu|thudm)", mid):
        return {"name": "Z.AI · ZHIPU GLM", "slug": "zai", "color": "#14b8a6"}
    if re.search(r"(?:^|[-_./:])qwen-?\d", mid):
        return {"name": "QWEN · ALIBABA", "slug": "qwen", "color": "#3b82f6"}
    if re.search(r"(?:^|[-_./:])deepseek[-_]?(?:v|r)?\d", mid):
        return {"name": "DEEPSEEK", "slug": "deepseek", "color": "#06b6d4"}
    if re.search(r"(?:^|[-_./:])(?:kimi[-_]?k\d|moonshot)", mid):
        return {"name": "MOONSHOT · KIMI", "slug": "kimi", "color": "#6366f1"}
    if re.search(r"(?:^|[-_./:])minimax[-_]?[mh]?\d", mid):
        return {"name": "MINIMAX", "slug": "minimax", "color": "#ec4899"}
    if re.search(r"(?:^|[-_./:])(?:gemini|gemma)-?\d", mid):
        return {"name": "GOOGLE", "slug": "google", "color": "#38bdf8"}
    return {"name": "OPENROUTER", "slug": "openrouter", "color": "#10b981"}
