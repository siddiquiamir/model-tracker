"""Multi-source scanners for Desktop Builds, CLI/SDK Tarballs, Open-Source Hubs, and Engine Registries."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import html
import io
import json
import math
import os
import pathlib
import re
import subprocess
import tarfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zlib

from tracker.extractor import (
    CACHE_DIR,
    EXCLUDED_EXACT,
    clean_go_model_id,
    extract_models_from_bytes,
    extract_models_from_text,
    fetch_elf_rodata_slice,
    fetch_range,
    humanize_model_id,
    infer_family_title,
    infer_provider,
    is_legacy_model_id,
)
from tracker.cli_insights import (
    build_cli_insights_card,
    extract_agy_cli_features,
    extract_agy_embedded_changelog,
    extract_markdown_changelog_sections,
    summarize_cli_insights,
)
from tracker.novelty import get_catalog, normalize, strip_variants

ANTIGRAVITY_RELEASES_URL = "https://antigravity-hub-auto-updater-974169037036.us-central1.run.app/releases"
ANTIGRAVITY_CLI_RELEASES_URL = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/releases"
ANTIGRAVITY_IDE_RELEASES_URL = "https://antigravity-ide-auto-updater-974169037036.us-central1.run.app/releases"
ANTIGRAVITY_IDE_INSIDER_URL = "https://antigravity-auto-updater-insider-974169037036.us-central1.run.app/"
ANTIGRAVITY_IDE_EDGEDL_BASE = "https://edgedl.me.gvt1.com/edgedl/release2/j0qc3/antigravity"
ANTIGRAVITY_GCS_BASE = "https://storage.googleapis.com/antigravity-public"
ANTIGRAVITY_INSIDERS_YML = f"{ANTIGRAVITY_GCS_BASE}/insiders/latest-x64-linux.yml"
ACP_REGISTRY_URL = "https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json"

_VENDOR_PREFIX_RE = re.compile(
    r"^(?:(?:us-gov|us|eu|global|apac)\.)?(?:anthropic\.|meta\.|mistral\.|amazon\.|cohere\.|ai21\.|xai\.|zai-|zhipu-|thudm-|moonshot-|minimax-|qwen-|deepseek-)"
)


def _canonical_model_slug(raw_key: str) -> str:
    """Normalize a model ID or provider/model key into a vendor-neutral, punctuation-free slug."""
    tail = raw_key.strip().lower().split("/")[-1].split(":")[0]
    tail = _VENDOR_PREFIX_RE.sub("", tail)
    if re.match(r"^(?:opus|sonnet|haiku|fable|mythos)-[0-9]", tail):
        tail = f"claude-{tail}"
    return re.sub(r"[-._]", "", tail)


def _base_model_slug(raw_key: str) -> str:
    """Canonical model slug with embedded YYYY-MM-DD / YYYYMMDD version date stamps stripped."""
    stripped = re.sub(r"[-_.]?202\d[-_.]?(?:0[1-9]|1[0-2])[-_.]?(?:0[1-9]|[12]\d|3[01])\b", "", raw_key.strip().lower())
    return _canonical_model_slug(stripped)


def verify_positive_control(
    observed: Set[str],
    anchors: Set[str],
    min_ratio: float = 0.5,
) -> Tuple[bool, str]:
    """
    Verify an expected sentinel ratio before trusting an absence or scrub result.
    Returns (True, "bootstrap") when anchors is empty.
    """
    anc_low = {str(a).strip().lower() for a in anchors if str(a).strip()}
    if not anc_low:
        return True, "bootstrap"
    obs_low = {str(o).strip().lower() for o in observed if str(o).strip()}
    matched = len(obs_low & anc_low)
    required = max(1, math.ceil(len(anc_low) * min_ratio))
    if matched < required:
        return False, f"positive_control_failed:{matched}/{len(anc_low)}"
    return True, f"ok:{matched}/{len(anc_low)}"


def _decompress_brotli(comp_bytes: bytes) -> bytes:
    """Decompress Brotli (.br) binary payloads using Python brotli or built-in Node.js zlib."""
    try:
        import brotli  # type: ignore

        return brotli.decompress(comp_bytes)
    except Exception:
        proc = subprocess.run(
            ["node", "-e", "process.stdout.write(require('zlib').brotliDecompressSync(require('fs').readFileSync(0)))"],
            input=comp_bytes,
            capture_output=True,
            timeout=30,
            check=True,
        )
        return proc.stdout


def _decode_http_body(resp: Any) -> bytes:
    """Read an HTTP response body and transparently decompress gzip/deflate payloads."""
    raw = resp.read()
    headers = getattr(resp, "headers", None)
    enc = str((headers.get("Content-Encoding") if headers else None) or "").strip().lower()
    if "gzip" in enc or raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw)
        except Exception:
            return raw
    if "deflate" in enc:
        try:
            return zlib.decompress(raw)
        except Exception:
            try:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
            except Exception:
                return raw
    return raw


_HTTP_CACHE_DIR = CACHE_DIR / "http_etag"
_HTTP_CACHE_LOCK = threading.RLock()
_HTTP_MEM_CACHE: Dict[str, Tuple[float, bytes]] = {}
_HTTP_MEM_TTL_SECONDS = 15.0


def _http_get_cached_bytes(
    url: str,
    timeout: int = 12,
    headers: Optional[Dict[str, str]] = None,
) -> bytes:
    """Fetch GET bytes with ETag/Last-Modified 304 support and 15s in-scan deduplication."""
    hdrs = dict(headers or {})
    auth_raw = str(hdrs.get("Authorization") or hdrs.get("x-api-key") or "")
    auth_fp = hashlib.sha256(auth_raw.encode("utf-8")).hexdigest()[:12] if auth_raw else ""
    ckey = hashlib.sha256(f"{url}|{auth_fp}".encode("utf-8")).hexdigest()[:24]

    now_m = time.monotonic()
    with _HTTP_CACHE_LOCK:
        mem_hit = _HTTP_MEM_CACHE.get(ckey)
        if mem_hit is not None and (now_m - mem_hit[0]) <= _HTTP_MEM_TTL_SECONDS:
            return mem_hit[1]

    meta_file = _HTTP_CACHE_DIR / f"{ckey}.json"
    body_file = _HTTP_CACHE_DIR / f"{ckey}.gz"
    if meta_file.is_file() and body_file.is_file():
        try:
            cmeta = json.loads(meta_file.read_text(encoding="utf-8"))
            if cmeta.get("etag") and "If-None-Match" not in hdrs:
                hdrs["If-None-Match"] = str(cmeta["etag"])
            if cmeta.get("last_modified") and "If-Modified-Since" not in hdrs:
                hdrs["If-Modified-Since"] = str(cmeta["last_modified"])
        except Exception:
            pass

    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            decoded = _decode_http_body(resp)
            resp_hdrs = getattr(resp, "headers", None)
            etag = str(resp_hdrs.get("ETag") or "").strip() if resp_hdrs and hasattr(resp_hdrs, "get") else ""
            lmod = str(resp_hdrs.get("Last-Modified") or "").strip() if resp_hdrs and hasattr(resp_hdrs, "get") else ""
            # Only cache responses carrying explicit validator headers so synthetic unit-test mocks never collide
            if (etag or lmod) and len(decoded) <= 24 * 1024 * 1024:
                with _HTTP_CACHE_LOCK:
                    _HTTP_MEM_CACHE[ckey] = (time.monotonic(), decoded)
                    if len(_HTTP_MEM_CACHE) > 256:
                        oldest_k = min(_HTTP_MEM_CACHE, key=lambda k: _HTTP_MEM_CACHE[k][0])
                        _HTTP_MEM_CACHE.pop(oldest_k, None)
                    try:
                        _HTTP_CACHE_DIR.mkdir(parents=True, exist_ok=True)
                        body_file.write_bytes(gzip.compress(decoded, compresslevel=1))
                        meta_file.write_text(json.dumps({"etag": etag, "last_modified": lmod}), encoding="utf-8")
                    except Exception:
                        pass
            return decoded
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and body_file.is_file():
            cached_bytes = gzip.decompress(body_file.read_bytes())
            with _HTTP_CACHE_LOCK:
                _HTTP_MEM_CACHE[ckey] = (time.monotonic(), cached_bytes)
            return cached_bytes
        raise


def _http_get_json(url: str, timeout: int = 12, extra_headers: Optional[Dict[str, str]] = None) -> Any:
    hdrs = {
        "User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)",
        "Accept": "application/json",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    return json.loads(_http_get_cached_bytes(url, timeout=timeout, headers=hdrs).decode("utf-8", "ignore"))


def _http_get_text(url: str, timeout: int = 12, extra_headers: Optional[Dict[str, str]] = None) -> str:
    hdrs = {"User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)"}
    if extra_headers:
        hdrs.update(extra_headers)
    return _http_get_cached_bytes(url, timeout=timeout, headers=hdrs).decode("utf-8", "ignore")


def _http_get_bytes(
    url: str,
    timeout: int = 20,
    max_bytes: int = 16 * 1024 * 1024,
    extra_headers: Optional[Dict[str, str]] = None,
) -> bytes:
    hdrs = {"User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)"}
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        clen = int(resp.headers.get("Content-Length") or 0)
        if clen > max_bytes:
            raise ValueError(f"Response too large ({clen} bytes)")
        buf = bytearray()
        while True:
            chunk = resp.read(min(262144, max_bytes + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"Response exceeded {max_bytes} byte limit")
        return bytes(buf)


def _http_get_json_browser(url: str, timeout: int = 15, extra_headers: Optional[Dict[str, str]] = None) -> Any:
    """Fetch JSON via curl_cffi TLS impersonation (for Cloudflare-fronted JSON APIs)."""
    from curl_cffi import requests as cffi_requests  # type: ignore

    hdrs = {
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    last_exc: Optional[Exception] = None
    for imp in ("chrome", "chrome124", "safari17_0"):
        try:
            resp = cffi_requests.get(url, headers=hdrs, impersonate=imp, timeout=timeout)
            if resp.status_code >= 400:
                import io

                err_body = resp.content[:1024] if getattr(resp, "content", None) else b""
                raise urllib.error.HTTPError(
                    url,
                    resp.status_code,
                    f"HTTP {resp.status_code}",
                    dict(resp.headers),
                    io.BytesIO(err_body),
                )
            return resp.json()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in (403, 429):
                raise
        except Exception as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("curl_cffi request failed")


def _format_evidence_diff(
    source_ref: str,
    prior_at: str,
    now_iso: str,
    added_lines: Optional[List[str]] = None,
    removed_lines: Optional[List[str]] = None,
) -> str:
    """Render a compact unified +/- forensic diff snippet for card & dossier inspection."""
    lines = [
        f"--- {source_ref} ({prior_at or 'prior scan'})",
        f"+++ {source_ref} ({now_iso})",
    ]
    for ln in (removed_lines or [])[:12]:
        lines.append(f"- {ln}")
    for ln in (added_lines or [])[:12]:
        lines.append(f"+ {ln}")
    return "\n".join(lines)


def _format_gateway_pricing(pricing_obj: Any, per_million: Optional[bool] = None) -> str:
    """Format router/gateway token pricing (input, output, optional cached input) into USD per 1M."""
    if not isinstance(pricing_obj, dict):
        return ""

    def _num(keys: Tuple[str, ...]) -> float:
        for k in keys:
            raw = pricing_obj.get(k)
            if raw is None or raw == "":
                continue
            try:
                val = float(raw)
                if val > 0:
                    return val
            except (TypeError, ValueError):
                continue
        return 0.0

    raw_inp = _num(("input", "prompt", "input_cost_per_token"))
    raw_out = _num(("output", "completion", "output_cost_per_token"))
    raw_cache = _num(("input_cache_read", "cache_read", "cached_input", "cache_read_input_token_cost"))
    if raw_inp <= 0 and raw_out <= 0:
        return ""

    if per_million is True:
        scale = 1.0
    elif per_million is False:
        scale = 1_000_000.0
    else:
        scale = 1_000_000.0 if 0 < max(raw_inp, raw_out) < 0.001 else 1.0

    inp = round(raw_inp * scale, 6)
    out = round(raw_out * scale, 6)
    cache = round(raw_cache * scale, 6)

    def _fmt(val: float) -> str:
        if val <= 0:
            return "$0.00"
        if val < 0.01:
            return f"${val:.4f}".rstrip("0").rstrip(".")
        return f"${val:.2f}"

    base = f"{_fmt(inp)} / {_fmt(out)} per 1M"
    if cache > 0:
        return f"{base} ({_fmt(cache)} cached)"
    return base


def _extract_gateway_modalities(row: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Extract normalized (input_modalities, output_modalities) from gateway model metadata."""
    mods = row.get("modalities") if isinstance(row.get("modalities"), dict) else {}
    arch = row.get("architecture") if isinstance(row.get("architecture"), dict) else {}
    raw_in = mods.get("input") or arch.get("input_modalities") or row.get("input_modalities") or []
    raw_out = mods.get("output") or arch.get("output_modalities") or row.get("output_modalities") or []
    in_mods = [str(x).lower().strip() for x in raw_in if str(x).strip()] if isinstance(raw_in, list) else []
    out_mods = [str(x).lower().strip() for x in raw_out if str(x).strip()] if isinstance(raw_out, list) else []
    return in_mods, out_mods


BASELINES_FILE = pathlib.Path(__file__).resolve().parent.parent / "data" / "source_baselines.json"
_BASELINES_LOCK = threading.RLock()
_BASELINE_SNAPSHOTS: Dict[int, Tuple[pathlib.Path, Dict[str, str]]] = {}


def _json_key_digest(val: Any) -> str:
    return hashlib.sha256(json.dumps(val, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _load_baselines() -> Dict[str, Any]:
    with _BASELINES_LOCK:
        target = BASELINES_FILE
        if target.exists():
            try:
                loaded = json.loads(target.read_text(encoding="utf-8"))
            except Exception as exc:
                raise RuntimeError(f"source_baselines.json is unreadable, refusing to overwrite it: {exc}") from exc
        else:
            loaded = {}
        if len(_BASELINE_SNAPSHOTS) > 128:
            _BASELINE_SNAPSHOTS.clear()
        _BASELINE_SNAPSHOTS[id(loaded)] = (target, {k: _json_key_digest(v) for k, v in loaded.items()})
        return loaded


def _save_baselines(data: Dict[str, Any]) -> None:
    """Thread-safe delta-merging atomic write so concurrent scanners never clobber disjoint keys."""
    with _BASELINES_LOCK:
        target = BASELINES_FILE
        target.parent.mkdir(parents=True, exist_ok=True)
        snap_rec = _BASELINE_SNAPSHOTS.get(id(data))
        snap = snap_rec[1] if (snap_rec is not None and snap_rec[0] == target) else None

        to_write = data
        if snap is not None and target.exists():
            try:
                disk = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(disk, dict):
                    for removed_k in set(snap.keys()) - set(data.keys()):
                        disk.pop(removed_k, None)
                    for k, v in data.items():
                        if _json_key_digest(v) != snap.get(k):
                            disk[k] = v
                    to_write = disk
            except Exception:
                to_write = data

        tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
        try:
            tmp.write_text(json.dumps(to_write, indent=2), encoding="utf-8", newline="\n")
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
        _BASELINE_SNAPSHOTS[id(data)] = (target, {k: _json_key_digest(v) for k, v in data.items()})


def group_models_by_family(model_ids: Set[str]) -> Dict[str, List[str]]:
    """
    Group a set of newly added model IDs into distinct model families so each family
    gets a focused, high-signal report card (e.g. 'Gemini 4 Argon', 'Claude Opus 5.5').
    """
    groups: Dict[str, List[str]] = {}
    for mid in sorted(model_ids):
        parts = mid.split("-")
        if len(parts) >= 3 and parts[0] == "gemini" and parts[1] == "4" and parts[2] in {
            "hydrogen", "helix", "helium", "lithium", "beryllium", "boron", "carbon", "nitrogen", "oxygen",
            "fluorine", "neon", "argon", "titanium", "krypton", "zirconium", "xenon", "radon", "barium",
            "cobalt", "gluon",
        }:
            key = f"gemini-4-{parts[2]}-r" if (len(parts) >= 4 and parts[3] == "r") else f"gemini-4-{parts[2]}"
        elif len(parts) >= 3 and parts[0] == "gemini" and parts[1] == "omni":
            key = "gemini-omni-flash"
        elif len(parts) >= 3 and parts[0] == "gemini" and parts[1] == "robotics":
            key = "gemini-robotics-er"
        elif len(parts) >= 3 and parts[0] == "gemini" and parts[1] == "nano":
            key = "gemini-nano-banana"
        elif len(parts) >= 4 and parts[0] == "claude" and parts[2].isdigit() and parts[3].isdigit():
            key = f"claude-{parts[1]}-{parts[2]}-{parts[3]}"
        elif len(parts) >= 3:
            key = f"{parts[0]}-{parts[1]}-{parts[2]}"
        else:
            key = mid
        groups.setdefault(key, []).append(mid)
    return groups


_AG_GCA_RPC_RE = re.compile(
    rb"/(google\.(?:gca\.aicode|internal\.cloud\.code)\.[a-z0-9_]+\.(?:PredictionService|JetskiRemoteAgentProxyService|JetskiService))/([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)*)"
)
_AG_STANDALONE_CAMEL_RE = re.compile(rb"(?<![A-Z])([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+){1,7})(?![a-z])")
_AG_FEATURE_RPC_KEYWORDS = re.compile(
    r"(?:Banked|Credit|BattleMode|VoiceChat|VoiceMode|Billing|Pricing|DeepThink|Genie|WorldModel|TierUpgrade|FlexQuota)",
    re.I,
)
_AG_ROUTINE_RPC_IGNORE = {
    "FetchQuotaStatus",
    "GetUserQuotaSummary",
    "RetrieveUserQuota",
    "RetrieveUserQuotaSummary",
}


def _has_rpc_proto_anchor(method: str, rodata: bytes) -> bool:
    """Return True when Go .rodata contains protobuf Request/Response/Handler symbols for exact method."""
    if not method or not rodata:
        return False
    m_bytes = method.encode("ascii", "ignore")
    return (
        (m_bytes + b"Request") in rodata
        or (m_bytes + b"Response") in rodata
        or (b"_" + m_bytes + b"_Handler") in rodata
    )


def _trim_go_rodata_method(raw_method: str, all_raw: List[str], rodata: bytes) -> str:
    """Strip Go .rodata glued suffixes (both lowercase like ...cloud and capitalized like ...Temporary)."""
    # 0. Protobuf symbol anchor (gold standard): if the exact method has Request/Response/Handler symbols,
    #    keep it verbatim; otherwise trim glued lowercase or PascalCase tails back to the longest anchored prefix.
    if rodata:
        if _has_rpc_proto_anchor(raw_method, rodata):
            return raw_method
        # 0a. Check PascalCase boundaries (e.g. ClaimBankedQuotaResetTemporary -> ClaimBankedQuotaReset, SteerTaskThe -> SteerTask)
        upper_indices = [idx for idx, ch in enumerate(raw_method) if idx >= 6 and ch.isupper()]
        for idx in reversed(upper_indices):
            cand = raw_method[:idx]
            if sum(1 for c in cand if c.isupper()) >= 2 and _has_rpc_proto_anchor(cand, rodata):
                return cand
        # 0b. Check glued lowercase tail on the last PascalCase segment (e.g. ClaimBankedQuotaResetcloud, ReadMcpAppResourcem)
        last_upper = max((idx for idx, ch in enumerate(raw_method) if ch.isupper()), default=-1)
        if last_upper > 0:
            for cut in range(len(raw_method) - 1, last_upper + 1, -1):
                cand = raw_method[:cut]
                if _has_rpc_proto_anchor(cand, rodata):
                    return cand

    # 1. Cross-service LCP fallback (for partial .rodata slices where Request/Response descriptors aren't in slice):
    #    If another service route shares a long prefix (>= 10 chars) ending right before a glued tail,
    #    their longest common prefix is the exact method name.
    for other in all_raw:
        if other == raw_method:
            continue
        i = 0
        lim = min(len(raw_method), len(other))
        while i < lim and raw_method[i] == other[i]:
            i += 1
        if i >= 10:
            lcp = raw_method[:i]
            tail_a = raw_method[i:]
            tail_b = other[i:]
            if tail_a and tail_a.islower() and (not tail_b or tail_b.islower()):
                return lcp
            if (
                tail_a
                and tail_a[0].isupper()
                and lcp[-1].islower()
                and (not tail_b or tail_b.islower())
                and not _has_rpc_proto_anchor(raw_method, rodata)
            ):
                return lcp

    # 2. Check if a shorter prefix (trimming trailing lowercase word) appears right before an uppercase symbol in .rodata
    #    (e.g. ClaimBankedQuotaResetStreamGenerateContent).
    last_upper = max((idx for idx, ch in enumerate(raw_method) if ch.isupper()), default=-1)
    if last_upper > 0 and len(raw_method) - last_upper >= 7:
        for cut in range(len(raw_method) - 2, last_upper + 2, -1):
            cand = raw_method[:cut]
            if re.search(re.escape(cand).encode("ascii") + rb"[A-Z\x00]", rodata):
                return cand
    return raw_method


_AG_UPCOMING_RPC_RE = re.compile(
    rb"/(google\.(?:gca\.aicode|internal\.cloud\.code|cloud\.aiplatform)\.[a-z0-9_]+\.(?:PredictionService|JetskiRemoteAgentProxyService|JetskiService|TaskService)|exa\.language_server_pb\.LanguageServerService)/([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+){1,7})"
)
_AG_UPCOMING_RPC_KEYWORDS = re.compile(
    r"(?:Avatar|PixelBot|Plugin|Swarm|Sandbox|WebPreview|RemoteControl|Narration|Voice|JjSync|Deployment|Browser|Reasoning|Effort|Thinking|DeepThink|Memory|Dream|Schedule|Automation|SteerTask|BattleMode|Banked|Credit|FlexQuota|TierUpgrade|Genie|WorldModel|Skill|Mcp|Canvas|Artifact|Orchestrat)",
    re.I,
)
_AG_UPCOMING_FLAG_RE = re.compile(
    rb"\b(?:G1_ULTRA_[A-Z0-9_]{2,32}|WS_AI_ULTRA_[A-Z0-9_]{2,32}|THINKING_LEVEL_[A-Z0-9_]{2,24}|AGY_CLI_[A-Z0-9_]{3,36}|SWARM_[A-Z0-9_]{3,32}|VOICE_[A-Z]{3,16}|PIXEL_BOT[A-Z0-9_]{0,24}|PixelBot[A-Za-z0-9_]{0,24}|REASONING_EFFORT_[A-Z0-9_]{2,24})\b"
)
_AG_UPCOMING_KEBAB_FLAG_RE = re.compile(
    rb"\b(?:enable|disable|allow|use)-agy-[a-z0-9]+(?:-[a-z0-9]+){1,6}\b"
)
_AG_UPCOMING_CUA_TOKEN_RE = re.compile(
    rb"\b(?:ax_menu|resolve_apps|cua_shell|vpixelbot:v\d+|computer_use_[a-z0-9_]{2,28})\b"
)
_AG_UPCOMING_RPC_IGNORE = {
    "FetchQuotaStatus",
    "GetUserQuotaSummary",
    "RetrieveUserQuota",
    "RetrieveUserQuotaSummary",
    "Login",
    "Logout",
    "AuthLogout",
    "Exit",
    "GetHover",
    "GetUpdateStatus",
    "GetGrantedScopes",
    "GetDefaultProjectDir",
    "SaveRemoteUserCredential",
    "UpdateCustomizationPathsFile",
    "CancelAgentTurn",
    "GetAgentRemoteSession",
}


def extract_antigravity_upcoming_features(full_rodata: bytes) -> Dict[str, List[str]]:
    """Extract upcoming user-facing gRPC endpoints and product feature flags from full ELF .rodata."""
    if not full_rodata:
        return {"rpcs": [], "flags": []}

    raw_pairs: List[Tuple[str, str]] = [
        (m.group(1).decode("ascii", "ignore"), m.group(2).decode("ascii", "ignore"))
        for m in _AG_UPCOMING_RPC_RE.finditer(full_rodata)
    ]
    all_raw = [rm for _, rm in raw_pairs]
    rpcs: Set[str] = set()
    for _, raw_method in raw_pairs:
        clean_method = _trim_go_rodata_method(raw_method, all_raw, full_rodata)
        for suffix in ("idx", "max", "bytes", "crypto", "string", "error", "proto", "json"):
            if clean_method.endswith(suffix) and len(clean_method) > len(suffix) + 6 and clean_method[-len(suffix) - 1].islower():
                cand = clean_method[: -len(suffix)]
                if cand.encode("ascii") in full_rodata:
                    clean_method = cand
                    break
        if clean_method in _AG_UPCOMING_RPC_IGNORE or not _AG_UPCOMING_RPC_KEYWORDS.search(clean_method):
            continue
        rpcs.add(clean_method)

    flags: Set[str] = set()
    for m in _AG_UPCOMING_FLAG_RE.finditer(full_rodata):
        tok = m.group(0).decode("ascii", "ignore").strip()
        if tok and not tok.endswith("_UNSPECIFIED") and not tok.endswith("_STALLED"):
            flags.add(tok)
    for pat in (_AG_UPCOMING_KEBAB_FLAG_RE, _AG_UPCOMING_CUA_TOKEN_RE):
        for m in pat.finditer(full_rodata):
            tok = m.group(0).decode("ascii", "ignore").strip()
            if tok:
                flags.add(tok)

    return {"rpcs": sorted(rpcs), "flags": sorted(flags)}


def extract_antigravity_feature_rpcs(rodata: bytes) -> Dict[str, List[str]]:
    """Extract clean, high-signal Google Antigravity gRPC feature routes from ELF .rodata bytes."""
    if not rodata:
        return {}
    raw_pairs: List[Tuple[str, str]] = [
        (m.group(1).decode("ascii", "ignore"), m.group(2).decode("ascii", "ignore"))
        for m in _AG_GCA_RPC_RE.finditer(rodata)
    ]
    all_raw = [rm for _, rm in raw_pairs]
    by_method: Dict[str, Set[str]] = {}
    for svc, raw_method in raw_pairs:
        clean_method = _trim_go_rodata_method(raw_method, all_raw, rodata)
        if clean_method in _AG_ROUTINE_RPC_IGNORE or not _AG_FEATURE_RPC_KEYWORDS.search(clean_method):
            continue
        by_method.setdefault(clean_method, set()).add(f"/{svc}/{clean_method}")
    return {k: sorted(v) for k, v in by_method.items()}


class AntigravityDesktopScanner:
    """
    Scans official Google Antigravity Stable & Insiders Linux x64 builds via ELF64 .rodata
    HTTP Range slicing and extracts compiled-in model identifier diffs.
    """

    def list_available_builds(self, max_stable: int = 8) -> List[Dict[str, str]]:
        builds: List[Dict[str, str]] = []
        try:
            releases = _http_get_json(ANTIGRAVITY_RELEASES_URL)
            for item in releases[:max_stable]:
                ver = item["version"]
                exec_id = item["execution_id"]
                builds.append(
                    {
                        "version": ver,
                        "channel": "stable",
                        "execution_id": exec_id,
                        "binary_url": f"{ANTIGRAVITY_GCS_BASE}/antigravity-hub/{ver}-{exec_id}/unsigned/language_server-linux-x64",
                        "feed_url": ANTIGRAVITY_RELEASES_URL,
                    }
                )
        except Exception as exc:
            print(f"[AntigravityScanner] Failed to list stable releases: {exc}")

        try:
            yml_text = _http_get_text(ANTIGRAVITY_INSIDERS_YML)
            m = re.search(r"version:\s*([0-9A-Za-z._-]+)", yml_text)
            if m:
                ins_ver = m.group(1).strip()
                builds.insert(
                    0,
                    {
                        "version": f"{ins_ver} (Insiders)",
                        "raw_version": ins_ver,
                        "channel": "insiders",
                        "binary_url": f"{ANTIGRAVITY_GCS_BASE}/insiders/{ins_ver}/unsigned/language_server-linux-x64",
                        "feed_url": ANTIGRAVITY_INSIDERS_YML,
                    },
                )
        except Exception as exc:
            print(f"[AntigravityScanner] Failed to fetch insiders channel: {exc}")

        return builds

    def get_build_timestamp(self, build: Dict[str, str]) -> str:
        """Fetch and cache the exact Last-Modified publication timestamp of a build on GCS."""
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        ver_slug = re.sub(r"[^0-9A-Za-z._-]", "_", build["version"])
        ts_file = CACHE_DIR / f"ag_ts_{ver_slug}.txt"
        if ts_file.exists():
            return ts_file.read_text(encoding="utf-8").strip()

        raw_v = build.get("raw_version", "")
        m = re.search(r"(202[0-9]{11})", raw_v)
        if m:
            d = m.group(1)
            iso = f"{d[:4]}-{d[4:6]}-{d[6:8]}T{d[8:10]}:{d[10:12]}:{d[12:14]}Z"
            ts_file.write_text(iso, encoding="utf-8")
            return iso

        try:
            from email.utils import parsedate_to_datetime
            req = urllib.request.Request(
                build["binary_url"],
                method="HEAD",
                headers={"User-Agent": "ModelPulse-Tracker/2.0"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                lm = resp.headers.get("Last-Modified")
                if lm:
                    dt = parsedate_to_datetime(lm).astimezone(timezone.utc)
                    iso = dt.isoformat()
                    ts_file.write_text(iso, encoding="utf-8")
                    return iso
        except Exception:
            pass
        return datetime.now(timezone.utc).isoformat()

    def get_rodata_for_build(self, build: Dict[str, str]) -> bytes:
        ver_slug = re.sub(r"[^0-9A-Za-z._-]", "_", build["version"])
        return fetch_elf_rodata_slice(
            build["binary_url"],
            cache_key=f"ag_{ver_slug}",
            max_bytes=3_500_000,
        )

    def get_full_rodata_for_build(self, build: Dict[str, str]) -> bytes:
        """Fetch full ELF .rodata (up to 20 MB, cached per build) so feature diffs have zero offset drift."""
        ver_slug = re.sub(r"[^0-9A-Za-z._-]", "_", build["version"])
        return fetch_elf_rodata_slice(
            build["binary_url"],
            cache_key=f"ag_full_{ver_slug}",
            max_bytes=20_000_000,
        )

    def get_models_for_build(self, build: Dict[str, str]) -> Set[str]:
        return extract_models_from_bytes(self.get_rodata_for_build(build))

    def get_feature_rpcs_for_build(self, build: Dict[str, str]) -> Dict[str, List[str]]:
        return extract_antigravity_feature_rpcs(self.get_rodata_for_build(build))

    def get_upcoming_features_for_build(self, build: Dict[str, str]) -> Dict[str, List[str]]:
        return extract_antigravity_upcoming_features(self.get_full_rodata_for_build(build))

    def get_build_models_map(self, max_stable: int = 8) -> Dict[str, List[str]]:
        """Return a map of {build_version: [sorted_model_ids]} for client-side build comparison."""
        builds = self.list_available_builds(max_stable=max_stable)
        out: Dict[str, List[str]] = {}
        for b in builds:
            try:
                out[b["version"]] = sorted(self.get_models_for_build(b))
            except Exception:
                pass
        return out

    def diff_two_builds(
        self,
        old_build: Dict[str, str],
        new_build: Dict[str, str],
        include_feature_rpcs: bool = False,
        include_feature_insights: bool = False,
    ) -> List[Dict[str, Any]]:
        old_models = self.get_models_for_build(old_build)
        new_models = self.get_models_for_build(new_build)
        added = new_models - old_models
        cards: List[Dict[str, Any]] = []
        pub_iso = self.get_build_timestamp(new_build)
        transition = f"{old_build['version']} -> {new_build['version']}"

        if added:
            family_groups = group_models_by_family(added)

            priority_order = sorted(
                family_groups.keys(),
                key=lambda k: (
                    0 if ("argon" in k or "carbon" in k or "hydrogen" in k or "helix" in k or "krypton" in k or "neon-r" in k or "xenon" in k or "radon" in k) else 1 if "5-5" in k else 2 if "omni" in k else 3,
                    k,
                ),
            )

            for fam_key in priority_order:
                mids = sorted(family_groups[fam_key])
                provider = infer_provider(mids[0])
                title = infer_family_title(mids)
                card_id = f"ag-{old_build['version']}-{new_build['version']}-{fam_key}"
                card_id = re.sub(r"[^a-zA-Z0-9._-]", "_", card_id)

                cards.append(
                    {
                        "id": card_id,
                        "category": "desktop-diff",
                        "scanner": "antigravity",
                        "header": f"ANTIGRAVITY DESKTOP DIFF · {provider['name']}",
                        "title": title,
                        "subtitle": "Verified desktop build comparison",
                        "build_label": "Build",
                        "build_transition": transition,
                        "old_version": old_build["version"],
                        "new_version": new_build["version"],
                        "models": [
                            {"id": mid, "name": humanize_model_id(mid)} for mid in mids
                        ],
                        "evidence": "resources/bin/language_server",
                        "source_text": "official public Linux x64 release archives.",
                        "disclaimer_1": "Verified differences between existing builds; this is not a newly published release announcement.",
                        "disclaimer_2": "Compiled-in names and identifiers. This does not confirm model rollout or account access.",
                        "provider_name": provider["name"],
                        "provider_slug": provider["slug"],
                        "accent_color": provider["color"],
                        "links": [
                            {"label": "Public release feed", "url": new_build["feed_url"]},
                            {"label": "Official build", "url": new_build["binary_url"]},
                        ],
                        "detected_at": pub_iso,
                    }
                )

        if include_feature_rpcs:
            old_rpcs = self.get_feature_rpcs_for_build(old_build)
            new_rpcs = self.get_feature_rpcs_for_build(new_build)
            new_rodata = self.get_rodata_for_build(new_build)
            added_methods = sorted(set(new_rpcs.keys()) - set(old_rpcs.keys()))
            for method in added_methods:
                # Guard against Go .rodata string-gluing artifacts on an already-existing RPC
                if any(
                    len(old_m) >= 10 and method.startswith(old_m) and method != old_m
                    for old_m in old_rpcs
                ) and not _has_rpc_proto_anchor(method, new_rodata):
                    continue
                routes = new_rpcs[method]
                readable = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", method)
                # Keep card_id stable per RPC method so daily Insiders build bumps never re-alert the same RPC
                card_id = re.sub(r"[^a-zA-Z0-9._-]", "_", f"ag-rpc-{method.lower()}")
                cards.append(
                    {
                        "id": card_id,
                        "category": "feature-rpc-diff",
                        "is_feature_rpc": True,
                        "card_headline": "New Antigravity RPC",
                        "scanner": "antigravity",
                        "header": "ANTIGRAVITY FEATURE RPC · Google",
                        "title": f"Antigravity {readable}",
                        "subtitle": "New gRPC feature route in Antigravity language_server",
                        "build_label": "Build",
                        "build_transition": transition,
                        "old_version": old_build["version"],
                        "new_version": new_build["version"],
                        "models": [{"id": method, "name": readable}] + [{"id": r, "name": r} for r in routes],
                        "evidence": "resources/bin/language_server",
                        "source_text": "official public Linux x64 release archives.",
                        "disclaimer_1": "Verified gRPC route difference between official Antigravity builds.",
                        "disclaimer_2": "Compiled-in RPC endpoint; does not confirm public rollout.",
                        "provider_name": "Google",
                        "provider_slug": "google",
                        "accent_color": "#4285F4",
                        "links": [
                            {"label": "Public release feed", "url": new_build["feed_url"]},
                            {"label": "Official build", "url": new_build["binary_url"]},
                        ],
                        "detected_at": pub_iso,
                    }
                )

        if include_feature_insights:
            try:
                old_feats = self.get_upcoming_features_for_build(old_build)
                new_feats = self.get_upcoming_features_for_build(new_build)
                added_up_rpcs = sorted(set(new_feats.get("rpcs") or []) - set(old_feats.get("rpcs") or []))
                added_up_flags = sorted(set(new_feats.get("flags") or []) - set(old_feats.get("flags") or []))

                is_insiders = new_build.get("channel") == "insiders"
                baselines = _load_baselines()
                seen_key = "ag_insiders_seen_features" if is_insiders else "ag_stable_seen_features"
                seen_state = baselines.setdefault(seen_key, {})
                prev_seen: Set[str] = set(seen_state.get("tokens") or [])
                prev_card = seen_state.get("latest_card")

                fresh_rpcs = [r for r in added_up_rpcs if r not in prev_seen]
                fresh_flags = [f for f in added_up_flags if f not in prev_seen]

                if fresh_rpcs or fresh_flags:
                    tool_name = "Antigravity Insiders" if is_insiders else "Antigravity Hub"
                    tool_slug = "antigravity-insiders" if is_insiders else "antigravity-hub"
                    insights = summarize_cli_insights(
                        tool_name=tool_name,
                        old_ver=old_build["version"],
                        new_ver=new_build["version"],
                        raw_bullets=[],
                        binary_deltas={
                            "feature_rpcs": fresh_rpcs,
                            "feature_flags": fresh_flags,
                        },
                        max_items=4,
                    )
                    if insights:
                        card = build_cli_insights_card(
                            tool_slug=tool_slug,
                            tool_name=tool_name,
                            provider_slug="google",
                            provider_name="Google",
                            accent_color="#4285F4",
                            old_version=old_build["version"],
                            new_version=new_build["version"],
                            insights=insights,
                            evidence="resources/bin/language_server (.rodata upcoming feature diff)",
                            source_text="official public Antigravity Linux x64 release archives.",
                            links=[
                                {"label": "Public release feed", "url": new_build["feed_url"]},
                                {"label": "Official build", "url": new_build["binary_url"]},
                            ],
                            detected_at=pub_iso,
                            icon_slug="antigravity",
                            scanner_name="antigravity",
                        )
                        seen_state["tokens"] = sorted(prev_seen | set(fresh_rpcs) | set(fresh_flags))
                        seen_state["latest_version"] = new_build["version"]
                        seen_state["latest_card"] = card
                        _save_baselines(baselines)
                        cards.append(card)
                elif isinstance(prev_card, dict) and prev_card.get("cli_insights"):
                    cards.append(prev_card)
            except Exception as exc:
                print(f"[AntigravityScanner] Feature insights diff warning ({transition}): {exc}")
        return cards

    def scan(self, max_stable: int = 8) -> List[Dict[str, Any]]:
        builds = self.list_available_builds(max_stable=max_stable)
        if len(builds) < 2:
            return []

        with ThreadPoolExecutor(max_workers=4) as pool:
            future_map = {pool.submit(self.get_models_for_build, b): b["version"] for b in builds}
            for fut in as_completed(future_map):
                try:
                    fut.result()
                except Exception as exc:
                    print(f"[AntigravityScanner] Build slice warning ({future_map[fut]}): {exc}")

        stable_builds = [b for b in builds if b.get("channel") == "stable"]
        insiders_builds = [b for b in builds if b.get("channel") == "insiders"]

        all_cards: List[Dict[str, Any]] = []

        if insiders_builds and stable_builds:
            try:
                all_cards.extend(
                    self.diff_two_builds(
                        stable_builds[0],
                        insiders_builds[0],
                        include_feature_rpcs=True,
                        include_feature_insights=True,
                    )
                )
            except Exception as exc:
                print(f"[AntigravityScanner] Insiders diff error: {exc}")

        for i in range(len(stable_builds) - 1):
            newer = stable_builds[i]
            older = stable_builds[i + 1]
            try:
                all_cards.extend(
                    self.diff_two_builds(
                        older,
                        newer,
                        include_feature_rpcs=(i == 0),
                        include_feature_insights=(i == 0),
                    )
                )
            except Exception as exc:
                print(f"[AntigravityScanner] Stable diff error ({older['version']} -> {newer['version']}): {exc}")

        return all_cards


class AntigravityCliScanner:
    """
    Scans standalone Google Antigravity CLI (`agy`) releases via the official auto-updater feed
    (antigravity-cli-auto-updater.../releases). Streams `cli_linux_x64.tar.gz` through zlib in
    chunks (zero disk bloat) and caches per-version model + feature-RPC snapshots in `.cache`.
    """

    def list_available_builds(self, max_builds: int = 3) -> List[Dict[str, str]]:
        builds: List[Dict[str, str]] = []
        try:
            releases = _http_get_json(ANTIGRAVITY_CLI_RELEASES_URL)
            for item in releases[:max_builds]:
                ver = str(item.get("version") or "").strip()
                exec_id = str(item.get("execution_id") or "").strip()
                if not ver or not exec_id:
                    continue
                builds.append(
                    {
                        "version": ver,
                        "execution_id": exec_id,
                        "archive_url": f"{ANTIGRAVITY_GCS_BASE}/antigravity-cli/{ver}-{exec_id}/linux-x64/cli_linux_x64.tar.gz",
                        "feed_url": ANTIGRAVITY_CLI_RELEASES_URL,
                    }
                )
        except Exception as exc:
            print(f"[AntigravityCliScanner] Failed to list CLI releases: {exc}")
        return builds

    def get_snapshot_for_build(self, build: Dict[str, str]) -> Dict[str, Any]:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^0-9A-Za-z._-]", "_", f"{build['version']}_{build['execution_id']}")
        snap_file = CACHE_DIR / f"ag_cli_{slug}.json"
        if snap_file.exists():
            try:
                cached = json.loads(snap_file.read_text(encoding="utf-8"))
                if "changelog_sections" in cached:
                    return cached
            except Exception:
                pass

        from email.utils import parsedate_to_datetime
        req = urllib.request.Request(
            build["archive_url"],
            headers={"User-Agent": "ModelPulse-Tracker/2.0"},
        )
        models: Set[str] = set()
        feature_rpcs: Dict[str, Set[str]] = {}
        changelog_sections: Dict[str, List[str]] = {}
        cli_subcommands: Set[str] = set()
        cli_slash_cmds: Set[str] = set()
        cli_flags: Set[str] = set()
        changelog_buf = bytearray()
        capturing_changelog = False
        pub_iso = datetime.now(timezone.utc).isoformat()
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        overlap = b""

        def _process_window(win: bytes) -> None:
            nonlocal capturing_changelog
            models.update(extract_models_from_bytes(win))
            for meth, routes in extract_antigravity_feature_rpcs(win).items():
                feature_rpcs.setdefault(meth, set()).update(routes)
            feats = extract_agy_cli_features(win)
            cli_subcommands.update(feats["subcommands"])
            cli_slash_cmds.update(feats["slash_commands"])
            cli_flags.update(feats["flags"])
            if not changelog_sections:
                if capturing_changelog:
                    changelog_buf.extend(win[len(overlap):] if len(win) > len(overlap) else win)
                    if len(changelog_buf) >= 36_000:
                        parsed = extract_agy_embedded_changelog(bytes(changelog_buf), max_sections=4)
                        if parsed:
                            changelog_sections.update(parsed)
                        capturing_changelog = False
                        changelog_buf.clear()
                else:
                    m_cl = re.search(rb"## ([1-9]\.[0-9]+\.[0-9]+)\r?\n\r?\n- ", win)
                    if m_cl:
                        tail_cl = win[m_cl.start():]
                        if len(tail_cl) >= 36_000:
                            parsed = extract_agy_embedded_changelog(tail_cl, max_sections=4)
                            if parsed:
                                changelog_sections.update(parsed)
                        else:
                            changelog_buf.extend(tail_cl)
                            capturing_changelog = True

        with urllib.request.urlopen(req, timeout=90) as resp:
            lm = resp.headers.get("Last-Modified")
            if lm:
                try:
                    pub_iso = parsedate_to_datetime(lm).astimezone(timezone.utc).isoformat()
                except Exception:
                    pass
            while True:
                compressed = resp.read(262_144)
                if not compressed:
                    break
                chunk = decomp.decompress(compressed)
                if not chunk:
                    continue
                window = overlap + chunk
                _process_window(window)
                overlap = window[-1024:]
            tail = decomp.flush()
            if tail:
                window = overlap + tail
                _process_window(window)
        if capturing_changelog and changelog_buf and not changelog_sections:
            parsed = extract_agy_embedded_changelog(bytes(changelog_buf), max_sections=4)
            if parsed:
                changelog_sections.update(parsed)

        snap = {
            "version": build["version"],
            "execution_id": build["execution_id"],
            "detected_at": pub_iso,
            "models": sorted(models),
            "feature_rpcs": {k: sorted(v) for k, v in feature_rpcs.items()},
            "changelog_sections": changelog_sections,
            "cli_features": {
                "subcommands": sorted(cli_subcommands)[:250],
                "slash_commands": sorted(cli_slash_cmds)[:250],
                "flags": sorted(cli_flags)[:400],
            },
        }
        try:
            snap_file.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        except Exception:
            pass
        return snap

    def diff_two_builds(
        self,
        old_build: Dict[str, str],
        new_build: Dict[str, str],
        include_feature_rpcs: bool = False,
        include_feature_insights: bool = False,
    ) -> List[Dict[str, Any]]:
        old_snap = self.get_snapshot_for_build(old_build)
        new_snap = self.get_snapshot_for_build(new_build)
        old_models = set(old_snap.get("models") or [])
        new_models = set(new_snap.get("models") or [])
        added = new_models - old_models
        cards: List[Dict[str, Any]] = []
        pub_iso = str(new_snap.get("detected_at") or datetime.now(timezone.utc).isoformat())
        transition = f"{old_build['version']} -> {new_build['version']}"

        if added:
            family_groups = group_models_by_family(added)
            for fam_key in sorted(family_groups.keys()):
                mids = sorted(family_groups[fam_key])
                provider = infer_provider(mids[0])
                title = infer_family_title(mids)
                card_id = re.sub(r"[^a-zA-Z0-9._-]", "_", f"ag-cli-{old_build['version']}-{new_build['version']}-{fam_key}")
                cards.append(
                    {
                        "id": card_id,
                        "category": "cli-diff",
                        "scanner": "antigravity-cli",
                        "header": f"ANTIGRAVITY CLI DIFF · {provider['name']}",
                        "title": title,
                        "subtitle": "Verified Antigravity CLI build comparison",
                        "build_label": "CLI",
                        "build_transition": transition,
                        "old_version": old_build["version"],
                        "new_version": new_build["version"],
                        "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in mids],
                        "evidence": "cli_linux_x64.tar.gz (agy binary)",
                        "source_text": "official public Antigravity CLI releases.",
                        "disclaimer_1": "Verified differences between official Antigravity CLI builds.",
                        "disclaimer_2": "Compiled-in model identifiers; does not confirm public rollout.",
                        "provider_name": provider["name"],
                        "provider_slug": provider["slug"],
                        "accent_color": provider["color"],
                        "links": [
                            {"label": "CLI release feed", "url": new_build["feed_url"]},
                            {"label": "Official CLI archive", "url": new_build["archive_url"]},
                        ],
                        "detected_at": pub_iso,
                    }
                )

        if include_feature_rpcs:
            old_rpcs = old_snap.get("feature_rpcs") or {}
            new_rpcs = new_snap.get("feature_rpcs") or {}
            added_rpcs = sorted(set(new_rpcs.keys()) - set(old_rpcs.keys()))
            for method in added_rpcs:
                routes = new_rpcs[method]
                readable = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", method)
                card_id = re.sub(r"[^a-zA-Z0-9._-]", "_", f"ag-rpc-{method.lower()}")
                cards.append(
                    {
                        "id": card_id,
                        "category": "feature-rpc-diff",
                        "is_feature_rpc": True,
                        "card_headline": "New AGY CLI RPC",
                        "scanner": "antigravity-cli",
                        "header": "ANTIGRAVITY CLI FEATURE RPC · Google",
                        "title": f"Antigravity {readable}",
                        "subtitle": "New gRPC feature route in Antigravity CLI",
                        "build_label": "CLI",
                        "build_transition": transition,
                        "old_version": old_build["version"],
                        "new_version": new_build["version"],
                        "models": [{"id": method, "name": readable}] + [{"id": r, "name": r} for r in routes],
                        "evidence": "cli_linux_x64.tar.gz (agy binary)",
                        "source_text": "official public Antigravity CLI releases.",
                        "disclaimer_1": "Verified gRPC route difference between official Antigravity CLI builds.",
                        "disclaimer_2": "Compiled-in RPC endpoint; does not confirm public rollout.",
                        "provider_name": "Google",
                        "provider_slug": "google",
                        "accent_color": "#4285F4",
                        "links": [
                            {"label": "CLI release feed", "url": new_build["feed_url"]},
                            {"label": "Official CLI archive", "url": new_build["archive_url"]},
                        ],
                        "detected_at": pub_iso,
                    }
                )

            # Emit a structured "New Antigravity CLI Insights" card when new embedded changelog
            # sections or significant compiled-in CLI capabilities appear in the latest build.
            old_cl = old_snap.get("changelog_sections") or {}
            new_cl = new_snap.get("changelog_sections") or {}
            new_cl_vers = [v for v in new_cl.keys() if v not in old_cl]
            raw_cl_bullets: List[str] = []
            cl_ver_label = ""
            if new_cl_vers:
                cl_ver_label = new_cl_vers[0]
                for v in new_cl_vers[:2]:
                    raw_cl_bullets.extend(new_cl.get(v) or [])

            old_feats = old_snap.get("cli_features") or {}
            new_feats = new_snap.get("cli_features") or {}
            bin_deltas: Dict[str, List[str]] = {
                "feature_rpcs": added_rpcs,
                "subcommands": sorted(set(new_feats.get("subcommands") or []) - set(old_feats.get("subcommands") or [])),
                "flags": sorted(set(new_feats.get("flags") or []) - set(old_feats.get("flags") or [])),
            }
            if raw_cl_bullets or added_rpcs or bin_deltas["subcommands"]:
                insights = summarize_cli_insights(
                    tool_name="Antigravity CLI",
                    old_ver=old_build["version"],
                    new_ver=new_build["version"],
                    raw_bullets=raw_cl_bullets,
                    binary_deltas=bin_deltas if (added_rpcs or bin_deltas["subcommands"]) else None,
                    max_items=3,
                )
                if insights:
                    cards.append(
                        build_cli_insights_card(
                            tool_slug="antigravity-cli",
                            tool_name="Antigravity CLI",
                            provider_slug="google",
                            provider_name="Google",
                            accent_color="#4285F4",
                            old_version=old_build["version"],
                            new_version=new_build["version"],
                            insights=insights,
                            evidence="cli_linux_x64.tar.gz (agy binary + embedded changelog)",
                            source_text="official public Antigravity CLI releases.",
                            links=[
                                {"label": "CLI release feed", "url": new_build["feed_url"]},
                                {"label": "Official CLI archive", "url": new_build["archive_url"]},
                            ],
                            detected_at=pub_iso,
                            changelog_version=cl_ver_label,
                            icon_slug="antigravity",
                            scanner_name="antigravity-cli",
                        )
                    )
        return cards

    def scan(self, max_builds: int = 3) -> List[Dict[str, Any]]:
        builds = self.list_available_builds(max_builds=max_builds)
        if len(builds) < 2:
            return []
        all_cards: List[Dict[str, Any]] = []
        for i in range(len(builds) - 1):
            newer = builds[i]
            older = builds[i + 1]
            try:
                all_cards.extend(self.diff_two_builds(older, newer, include_feature_rpcs=(i == 0)))
            except Exception as exc:
                print(f"[AntigravityCliScanner] Diff error ({older['version']} -> {newer['version']}): {exc}")
        return all_cards


class AntigravityAcpScanner:
    """
    Scans Google Antigravity ACP (Agent Client Protocol) Server releases directly on
    Google's Release CDN (dl.google.com/agy-extensions/releases/...) by extracting the
    embedded Google3 Discovery Document (cloudcode-pa_prod_google_rest_v1internal.json)
    inside agy_acp_server.par. Detects both new version releases (1.4.2 -> 1.4.3 -> 1.4.4)
    and In-Place CDN Revision Drops (when Google overwrites a release zip in place).
    """

    CDN_URL_TEMPLATE = "https://dl.google.com/agy-extensions/releases/macos/agy-acp-server-{ver}-darwin-arm64.zip"
    SEED_VERSIONS = ["1.4.0", "1.4.1"]
    DISCOVERY_DOC_PATH = "google3/google/internal/cloud/code/cloudcode-pa_prod_google_rest_v1internal.json"

    @staticmethod
    def _ver_key(v: str) -> Tuple[int, ...]:
        parts = []
        for x in re.split(r"[.-]", str(v or "")):
            if x.isdigit():
                parts.append(int(x))
        return tuple(parts) or (0,)

    def _fetch_registry_versions(self) -> Dict[str, str]:
        """Pull canonical antigravity-acp version & archive URL from the public ACP Registry."""
        found: Dict[str, str] = {}
        try:
            doc = _http_get_json(ACP_REGISTRY_URL, timeout=12)
            for agent in (doc.get("agents") or []):
                if not isinstance(agent, dict):
                    continue
                aid = str(agent.get("id") or "").lower().strip()
                if aid != "antigravity-acp":
                    continue
                ver = str(agent.get("version") or "").strip()
                dist = (agent.get("distribution") or {}).get("binary") or {}
                arch_obj = dist.get("darwin-aarch64") or dist.get("darwin-x86_64") or next(iter(dist.values()), {})
                url = str((arch_obj or {}).get("archive") or "").strip()
                if ver:
                    found[ver] = url or self.CDN_URL_TEMPLATE.format(ver=ver)
        except Exception:
            pass
        return found

    def _candidate_versions(self, known: List[str], registry_vers: Optional[Iterable[str]] = None) -> List[str]:
        """Known + canonical ACP Registry versions + plausible next semver bumps."""
        cands: Set[str] = set(known) | set(self.SEED_VERSIONS) | set(registry_vers or [])
        if cands:
            top = self._ver_key(max(cands, key=self._ver_key))
            major = top[0] if len(top) > 0 else 1
            minor = top[1] if len(top) > 1 else 4
            patch = top[2] if len(top) > 2 else 0
            cands.update(f"{major}.{minor}.{patch + i}" for i in range(1, 4))
            cands.update({f"{major}.{minor + 1}.0", f"{major}.{minor + 1}.1", f"{major + 1}.0.0"})
        return sorted(cands, key=self._ver_key)

    def _head_release(self, ver: str, override_url: str = "") -> Optional[Dict[str, Any]]:
        url = override_url or self.CDN_URL_TEMPLATE.format(ver=ver)
        try:
            from email.utils import parsedate_to_datetime
            req = urllib.request.Request(
                url,
                method="HEAD",
                headers={"User-Agent": "ModelPulse-Tracker/2.0"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status != 200:
                    return None
                cl = int(resp.headers.get("Content-Length", "0") or 0)
                lm = resp.headers.get("Last-Modified", "")
                etag = (resp.headers.get("ETag", "") or "").strip('"')
                iso_ts = datetime.now(timezone.utc).isoformat()
                if lm:
                    try:
                        iso_ts = parsedate_to_datetime(lm).astimezone(timezone.utc).isoformat()
                    except Exception:
                        pass
                return {
                    "version": ver,
                    "url": url,
                    "zip_size": cl,
                    "last_modified": lm,
                    "etag": etag,
                    "detected_at": iso_ts,
                }
        except Exception:
            return None

    def _extract_discovery_snapshot(self, ver: str, head_meta: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Download the Range slice of agy-acp-server-{ver}-darwin-arm64.zip and extract the Discovery Doc."""
        raw_zip = fetch_range(head_meta["url"], 0, 38_000_000, timeout=60)
        fn_len = int.from_bytes(raw_zip[26:28], "little")
        extra_len = int.from_bytes(raw_zip[28:30], "little")
        data_start = 30 + fn_len + extra_len
        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
        uncomp = decomp.decompress(raw_zip[data_start:])

        needle = b"cloudcode-pa_prod_google_rest_v1internal.json"
        pos = 0
        while True:
            idx = uncomp.find(needle, pos)
            if idx == -1:
                return self._extract_python_par_snapshot(ver, head_meta, uncomp)
            pk_start = uncomp.rfind(b"PK\x03\x04", 0, idx + 1)
            fn_len = int.from_bytes(uncomp[pk_start + 26 : pk_start + 28], "little")
            ex_len = int.from_bytes(uncomp[pk_start + 28 : pk_start + 30], "little")
            fname = uncomp[pk_start + 30 : pk_start + 30 + fn_len].decode("utf-8", "ignore")
            if "cloudcode-pa_prod_google_rest_v1internal.json" in fname:
                pk_end = uncomp.find(b"PK\x03\x04", pk_start + 4)
                body = uncomp[pk_start + 30 + fn_len + ex_len : pk_end]
                doc = json.loads(body.decode("utf-8"))
                prop = doc["schemas"]["ExaCodeiumCommonPbModelInfo"]["properties"]["modelId"]
                enums = prop.get("enum", [])
                descs = prop.get("enumDescriptions", [])
                active_count = len([1 for e, d in zip(enums, descs) if d or "PLACEHOLDER" not in e])
                models = [d for d in descs if d]
                enum_map = {d: e for e, d in zip(enums, descs) if d}
                return {
                    "version": ver,
                    "url": head_meta["url"],
                    "zip_size": head_meta["zip_size"],
                    "last_modified": head_meta["last_modified"],
                    "etag": head_meta["etag"],
                    "detected_at": head_meta["detected_at"],
                    "doc_size": len(body),
                    "active_count": active_count,
                    "models": models,
                    "enum_map": enum_map,
                }
            pos = idx + 1

    def _extract_python_par_snapshot(
        self,
        ver: str,
        head_meta: Dict[str, Any],
        uncomp: bytes,
    ) -> Optional[Dict[str, Any]]:
        """Fallback for ACP >=1.4.5 where Discovery JSON was replaced by Python catalog modules."""
        if b"DEFAULT_MODEL_METADATA_MAP" not in uncomp and b"_thinking_family" not in uncomp:
            return None
        text = uncomp.decode("latin-1", errors="ignore")
        families = {
            m.lower()
            for m in re.findall(r'_thinking_family\(\s*"([a-z0-9._-]+)"', text, flags=re.IGNORECASE)
        }
        models = sorted(families | extract_models_from_bytes(uncomp))
        if not models:
            return None
        return {
            "version": ver,
            "url": head_meta["url"],
            "zip_size": head_meta["zip_size"],
            "last_modified": head_meta["last_modified"],
            "etag": head_meta["etag"],
            "detected_at": head_meta["detected_at"],
            "doc_size": len(uncomp),
            "active_count": len(models),
            "models": models,
            "enum_map": {},
            "catalog_mode": "python-par",
        }

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        acp_releases: Dict[str, Any] = baselines.setdefault("acp_releases", {})
        changed = False

        registry_map = self._fetch_registry_versions()
        candidates = self._candidate_versions(list(acp_releases.keys()), registry_vers=registry_map.keys())
        with ThreadPoolExecutor(max_workers=4) as pool:
            heads = dict(
                zip(
                    candidates,
                    pool.map(lambda v: self._head_release(v, registry_map.get(v, "")), candidates),
                )
            )

        for ver in candidates:
            head_meta = heads.get(ver)
            if not head_meta:
                continue
            existing = acp_releases.get(ver)
            is_missing = existing is None
            is_revised = (
                existing is not None
                and (
                    existing.get("etag") != head_meta["etag"]
                    or existing.get("zip_size") != head_meta["zip_size"]
                )
            )
            if is_missing or is_revised:
                try:
                    snap = self._extract_discovery_snapshot(ver, head_meta)
                    if snap:
                        if is_revised and existing:
                            snap["initial_snapshot"] = existing.get("initial_snapshot") or {
                                "doc_size": existing.get("doc_size"),
                                "active_count": existing.get("active_count"),
                                "models": existing.get("models", []),
                                "etag": existing.get("etag"),
                                "last_modified": existing.get("last_modified"),
                            }
                        acp_releases[ver] = snap
                        changed = True
                except Exception as exc:
                    print(f"[AntigravityAcpScanner] Extraction warning ({ver}): {exc}")

        if changed:
            _save_baselines(baselines)

        from tracker.acp_lifecycle import classify_identifier, signal_priority_for_class

        def _classify_acp_models(
            mids: List[str],
            emap: Dict[str, str],
        ) -> Tuple[List[Dict[str, Any]], str]:
            kept: List[Dict[str, Any]] = []
            priorities: Set[str] = set()
            for mid in mids:
                ek = emap.get(mid, "")
                vclass = classify_identifier(mid, ek)
                prio = signal_priority_for_class(vclass)
                if prio == "exclude":
                    continue
                priorities.add(prio)
                short_ek = ek.replace("MODEL_PLACEHOLDER_", "") if ek else ""
                label = f"{humanize_model_id(mid)} ({short_ek})" if short_ek else humanize_model_id(mid)
                kept.append({"id": mid, "name": label, "variant_class": vclass, "alert_priority": prio})
            tier = "high" if "high" in priorities else ("medium" if "medium" in priorities else "low")
            return kept, tier

        cards: List[Dict[str, Any]] = []
        sorted_vers = sorted(acp_releases.keys(), key=self._ver_key)

        # 1. Emit In-Place Revision Drop cards (e.g. v1.4.3 Initial -> v1.4.3 Revision)
        revision_covered_models: Set[str] = set()
        for ver in reversed(sorted_vers):
            snap = acp_releases[ver]
            init_snap = snap.get("initial_snapshot")
            if not init_snap:
                continue
            old_models = set(init_snap.get("models", []))
            new_models = [m for m in snap.get("models", []) if m not in old_models]
            if not new_models:
                continue
            revision_covered_models.update(new_models)
            enum_map = snap.get("enum_map", {})
            classified_models, signal_tier = _classify_acp_models(new_models, enum_map)
            if not classified_models:
                continue
            old_doc = init_snap.get("doc_size", 0)
            new_doc = snap.get("doc_size", 0)
            old_act = init_snap.get("active_count", 0)
            new_act = snap.get("active_count", 0)
            doc_diff = new_doc - old_doc
            act_diff = new_act - old_act
            is_python_par = snap.get("catalog_mode") == "python-par"
            ev_path = "agy_acp_server.par -> Python model catalog" if is_python_par else f"agy_acp_server.par -> {self.DISCOVERY_DOC_PATH}"

            cards.append(
                {
                    "id": f"ag-acp-{ver}-revision-diff",
                    "category": "desktop-diff",
                    "scanner": "antigravity-acp",
                    "signal_tier": signal_tier,
                    "skip_discord": signal_tier == "low",
                    "header": f"ANTIGRAVITY ACP (IN-PLACE REVISION) · v{ver}",
                    "title": f"{infer_family_title([m['id'] for m in classified_models])} (ACP v{ver} Revision)",
                    "subtitle": f"Google Release CDN Ninja Revision Drop · Active Models: {old_act} -> {new_act} ({act_diff:+d}) · {len(classified_models)} added / 0 removed",
                    "build_label": "Python Catalog Diff" if is_python_par else "Discovery Doc Diff",
                    "build_transition": f"v{ver} (Initial) -> v{ver} (Revision) · {old_doc:,} -> {new_doc:,} bytes ({doc_diff:+,})",
                    "old_version": f"{ver} (Initial)",
                    "new_version": f"{ver} (Revision)",
                    "models": classified_models,
                    "evidence": ev_path,
                    "source_text": "official Google Antigravity ACP Server release archive on dl.google.com.",
                    "disclaimer_1": f"Detected in-place CDN revision of agy-acp-server-{ver}: embedded catalog changed by {doc_diff:+,} bytes ({old_act} -> {new_act} active models).",
                    "disclaimer_2": "Evidence-classified model identifiers (named production/teamfood variants prioritized over internal -tf slots).",
                    "provider_name": "GOOGLE",
                    "provider_slug": "google",
                    "accent_color": "#38bdf8",
                    "links": [
                        {"label": f"ACP v{ver} CDN Archive", "url": snap["url"]},
                        {"label": "AUR agy-acp-server", "url": "https://aur.archlinux.org/packages/agy-acp-server"},
                    ],
                    "detected_at": snap.get("detected_at", datetime.now(timezone.utc).isoformat()),
                }
            )

        # 2. Emit consecutive version diffs (e.g. 1.4.3 -> 1.4.4) for every published release pair
        for old_v, new_v in zip(sorted_vers, sorted_vers[1:]):
            oldest_snap = acp_releases[old_v]
            latest_snap = acp_releases[new_v]
            init_or_latest = latest_snap.get("initial_snapshot") or latest_snap
            enum_map = latest_snap.get("enum_map", {})
            base_models = set(oldest_snap.get("models", []))
            added_across = [
                m for m in latest_snap.get("models", [])
                if m not in base_models and m not in revision_covered_models
            ]
            if not added_across:
                continue
            classified_models, signal_tier = _classify_acp_models(added_across, enum_map)
            if not classified_models:
                continue
            old_doc = oldest_snap.get("doc_size", 0)
            new_doc = init_or_latest.get("doc_size", latest_snap.get("doc_size", 0))
            old_act = oldest_snap.get("active_count", 0)
            new_act = init_or_latest.get("active_count", latest_snap.get("active_count", 0))
            doc_diff = new_doc - old_doc
            act_diff = new_act - old_act
            is_python_par = latest_snap.get("catalog_mode") == "python-par"
            ev_path = "agy_acp_server.par -> Python model catalog" if is_python_par else f"agy_acp_server.par -> {self.DISCOVERY_DOC_PATH}"
            doc_lbl = "Python Catalog" if is_python_par else "Discovery Doc"

            cards.append(
                {
                    "id": f"ag-acp-{old_v}-{new_v}-diff",
                    "category": "desktop-diff",
                    "scanner": "antigravity-acp",
                    "signal_tier": signal_tier,
                    "skip_discord": signal_tier == "low",
                    "header": "ANTIGRAVITY ACP (UNMANIFESTED DROP) · GOOGLE",
                    "title": f"{infer_family_title([m['id'] for m in classified_models])} (ACP v{new_v} {doc_lbl})",
                    "subtitle": f"Google Release CDN (Pre-Manifest) · Active Models: {old_act} -> {new_act} ({act_diff:+d}) · {len(classified_models)} added",
                    "build_label": f"{doc_lbl} Diff",
                    "build_transition": f"v{old_v} -> v{new_v} · {old_doc:,} -> {new_doc:,} bytes ({doc_diff:+,})",
                    "old_version": old_v,
                    "new_version": new_v,
                    "models": classified_models,
                    "evidence": ev_path,
                    "source_text": "official Google Antigravity ACP Server release archives on dl.google.com.",
                    "disclaimer_1": f"Extracted from the embedded Google internal Cloud Code {doc_lbl} ({old_doc:,} -> {new_doc:,} bytes, {doc_diff:+,}).",
                    "disclaimer_2": "Evidence-classified model identifiers (named production/teamfood variants prioritized over internal -tf slots).",
                    "provider_name": "GOOGLE",
                    "provider_slug": "google",
                    "accent_color": "#38bdf8",
                    "links": [
                        {"label": f"ACP v{new_v} CDN Archive", "url": latest_snap["url"]},
                        {"label": f"ACP v{old_v} CDN Archive", "url": oldest_snap["url"]},
                    ],
                    "detected_at": latest_snap.get("detected_at", datetime.now(timezone.utc).isoformat()),
                }
            )

        return cards


class AntigravityIdeScanner:
    """
    Scans Google Antigravity IDE Stable & Insiders Linux x64 releases from the dedicated
    IDE auto-updater feeds (antigravity-ide-auto-updater & antigravity-auto-updater-insider)
    by streaming `Antigravity IDE.tar.gz` / `Antigravity IDE - Insiders.tar.gz` through zlib
    with zero disk bloat and per-version `.cache` snapshots.
    """

    def list_available_builds(self, max_stable: int = 2) -> List[Dict[str, str]]:
        builds: List[Dict[str, str]] = []
        try:
            releases = _http_get_json(ANTIGRAVITY_IDE_RELEASES_URL, timeout=15)
            for item in (releases or [])[:max_stable]:
                ver = str(item.get("version") or "").strip()
                exec_id = str(item.get("execution_id") or "").strip()
                if not ver or not exec_id:
                    continue
                builds.append(
                    {
                        "version": ver,
                        "channel": "stable",
                        "execution_id": exec_id,
                        "archive_url": f"{ANTIGRAVITY_IDE_EDGEDL_BASE}/stable/{ver}-{exec_id}/linux-x64/Antigravity%20IDE.tar.gz",
                        "feed_url": ANTIGRAVITY_IDE_RELEASES_URL,
                    }
                )
        except Exception as exc:
            print(f"[AntigravityIdeScanner] Failed to list IDE stable releases: {exc}")

        try:
            txt = _http_get_text(ANTIGRAVITY_IDE_INSIDER_URL, timeout=15)
            m = re.search(r"Current version:\s*([0-9A-Za-z._-]+)", txt)
            if m:
                ins_ver = m.group(1).strip()
                builds.insert(
                    0,
                    {
                        "version": f"{ins_ver} (IDE Insiders)",
                        "raw_version": ins_ver,
                        "channel": "insiders",
                        "execution_id": ins_ver,
                        "archive_url": f"{ANTIGRAVITY_IDE_EDGEDL_BASE}/insider/{ins_ver}/linux-x64/Antigravity%20IDE%20-%20Insiders.tar.gz",
                        "feed_url": ANTIGRAVITY_IDE_INSIDER_URL,
                    },
                )
        except Exception as exc:
            print(f"[AntigravityIdeScanner] Failed to fetch IDE insiders channel: {exc}")

        return builds

    def get_snapshot_for_build(self, build: Dict[str, str]) -> Dict[str, Any]:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^0-9A-Za-z._-]", "_", f"{build['channel']}_{build['version']}_{build['execution_id']}")
        snap_file = CACHE_DIR / f"ag_ide_{slug}.json"
        if snap_file.exists():
            try:
                return json.loads(snap_file.read_text(encoding="utf-8"))
            except Exception:
                pass

        from email.utils import parsedate_to_datetime
        req = urllib.request.Request(
            build["archive_url"],
            headers={"User-Agent": "ModelPulse-Tracker/2.0"},
        )
        models: Set[str] = set()
        pub_iso = datetime.now(timezone.utc).isoformat()
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        overlap = b""

        with urllib.request.urlopen(req, timeout=120) as resp:
            lm = resp.headers.get("Last-Modified")
            if lm:
                try:
                    pub_iso = parsedate_to_datetime(lm).astimezone(timezone.utc).isoformat()
                except Exception:
                    pass
            while True:
                compressed = resp.read(262_144)
                if not compressed:
                    break
                chunk = decomp.decompress(compressed)
                if not chunk:
                    continue
                window = overlap + chunk
                models.update(extract_models_from_bytes(window))
                overlap = window[-1024:]
            tail = decomp.flush()
            if tail:
                models.update(extract_models_from_bytes(overlap + tail))

        snap = {
            "version": build["version"],
            "channel": build["channel"],
            "execution_id": build["execution_id"],
            "detected_at": pub_iso,
            "models": sorted(models),
        }
        try:
            snap_file.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        except Exception:
            pass
        return snap

    def scan(self, max_stable: int = 2) -> List[Dict[str, Any]]:
        builds = self.list_available_builds(max_stable=max_stable)
        if len(builds) < 2:
            return []
        cards: List[Dict[str, Any]] = []
        for i in range(len(builds) - 1):
            newer = builds[i]
            older = builds[i + 1]
            try:
                old_snap = self.get_snapshot_for_build(older)
                new_snap = self.get_snapshot_for_build(newer)
                added = set(new_snap.get("models") or []) - set(old_snap.get("models") or [])
                if not added:
                    continue
                pub_iso = str(new_snap.get("detected_at") or datetime.now(timezone.utc).isoformat())
                transition = f"{older['version']} -> {newer['version']}"
                family_groups = group_models_by_family(added)
                for fam_key in sorted(family_groups.keys()):
                    mids = sorted(family_groups[fam_key])
                    provider = infer_provider(mids[0])
                    title = infer_family_title(mids)
                    card_id = re.sub(r"[^a-zA-Z0-9._-]", "_", f"ag-ide-{older['version']}-{newer['version']}-{fam_key}")
                    cards.append(
                        {
                            "id": card_id,
                            "category": "desktop-diff",
                            "scanner": "antigravity-ide",
                            "header": f"ANTIGRAVITY IDE DIFF · {provider['name']}",
                            "title": title,
                            "subtitle": "Verified Antigravity IDE release comparison",
                            "build_label": "IDE",
                            "build_transition": transition,
                            "old_version": older["version"],
                            "new_version": newer["version"],
                            "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in mids],
                            "evidence": "Antigravity IDE Linux x64 archive",
                            "source_text": "official public Antigravity IDE releases.",
                            "disclaimer_1": "Verified differences between official Antigravity IDE builds.",
                            "disclaimer_2": "Compiled-in model identifiers; does not confirm public rollout.",
                            "provider_name": provider["name"],
                            "provider_slug": provider["slug"],
                            "accent_color": provider["color"],
                            "links": [
                                {"label": "IDE release feed", "url": newer["feed_url"]},
                                {"label": "Official IDE archive", "url": newer["archive_url"]},
                            ],
                            "detected_at": pub_iso,
                        }
                    )
            except Exception as exc:
                print(f"[AntigravityIdeScanner] Diff error ({older['version']} -> {newer['version']}): {exc}")
        return cards


class CliInsightsScanner:
    """
    Tracks high-signal feature & capability updates across major agent CLIs
    (Claude Code, OpenAI Codex, Gemini CLI) and emits structured `cli-insights` cards.
    Antigravity CLI insights are emitted directly by `AntigravityCliScanner`.
    """

    def _github_headers(self) -> Dict[str, str]:
        headers = {
            "User-Agent": "ModelPulse-Tracker/2.0",
            "Accept": "application/vnd.github+json",
        }
        tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        return headers

    def _fetch_claude_code_latest(self) -> Optional[Tuple[str, str, List[str], str, str]]:
        url = "https://raw.githubusercontent.com/anthropics/claude-code/main/CHANGELOG.md"
        txt = _http_get_text(url, timeout=15)
        sections = extract_markdown_changelog_sections(txt, max_sections=3)
        vers = list(sections.keys())
        if not vers:
            return None
        new_ver = vers[0]
        old_ver = vers[1] if len(vers) > 1 else ""
        return (
            old_ver,
            new_ver,
            sections[new_ver],
            datetime.now(timezone.utc).isoformat(),
            "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md",
        )

    def _fetch_github_releases_atom(self, repo: str) -> Optional[Tuple[str, str, List[str], str, str]]:
        """Rate-limit-free GitHub Releases Atom feed fallback when api.github.com returns 403/429."""
        import html as _html
        url = f"https://github.com/{repo}/releases.atom"
        xml_txt = _http_get_text(url, timeout=15)
        root = ET.fromstring(xml_txt)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        entries = root.findall("a:entry", ns)
        usable = []
        for entry in entries[:8]:
            title = (entry.findtext("a:title", default="", namespaces=ns) or "").strip()
            link_el = entry.find("a:link", ns)
            href = (link_el.attrib.get("href") if link_el is not None else "") or f"https://github.com/{repo}/releases"
            tag = href.rstrip("/").split("/")[-1] if "/tag/" in href else title
            tag = re.sub(r"^(?:rust-|cli-)?v?", "", tag.strip())
            if not tag or any(k in tag.lower() for k in ("alpha", "beta", "nightly", "rc", "preview", "canary")):
                continue
            raw_html = entry.findtext("a:content", default="", namespaces=ns) or ""
            # Extract list items `<li>...</li>` into markdown bullets
            li_items = re.findall(r"<li[^>]*>(.*?)</li>", raw_html, flags=re.S | re.I)
            bullets: List[str] = []
            for li in li_items:
                li = re.sub(r"<code[^>]*>(.*?)</code>", r"`\1`", li, flags=re.S | re.I)
                li = re.sub(r"<[^>]+>", " ", li)
                li = re.sub(r"\s+", " ", _html.unescape(li)).strip()
                if len(li) >= 16:
                    bullets.append(li)
            updated = (entry.findtext("a:updated", default="", namespaces=ns) or "").strip() or datetime.now(timezone.utc).isoformat()
            if bullets:
                usable.append((tag, bullets, updated, href))
        if not usable:
            return None
        new_ver, bullets, pub_at, html_url = usable[0]
        old_ver = usable[1][0] if len(usable) > 1 else ""
        return (old_ver, new_ver, bullets, pub_at, html_url)

    def _fetch_github_releases_latest(self, repo: str, allow_prerelease: bool = False) -> Optional[Tuple[str, str, List[str], str, str]]:
        def _norm_tag(r: Dict[str, Any]) -> str:
            t = str(r.get("tag_name") or r.get("name") or "").strip()
            return re.sub(r"^(?:rust-|cli-)?v?", "", t)

        # 1. Hit `/releases/latest` first so repos with dozens of prerelease alpha stubs (like openai/codex)
        #    always resolve directly to the latest full stable release notes.
        latest_rel: Optional[Dict[str, Any]] = None
        if not allow_prerelease:
            try:
                req_lat = urllib.request.Request(
                    f"https://api.github.com/repos/{repo}/releases/latest",
                    headers=self._github_headers(),
                )
                with urllib.request.urlopen(req_lat, timeout=15) as resp:
                    obj = json.loads(resp.read().decode("utf-8"))
                    if isinstance(obj, dict) and str(obj.get("body") or "").strip():
                        latest_rel = obj
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 429):
                    return self._fetch_github_releases_atom(repo)
            except Exception:
                pass

        # 2. Fetch recent releases list to find the previous stable version (and fallback if latest is a 1-line patch).
        releases: List[Dict[str, Any]] = []
        url = f"https://api.github.com/repos/{repo}/releases?per_page=20"
        req = urllib.request.Request(url, headers=self._github_headers())
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if isinstance(data, list):
                    releases = data
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and latest_rel is None:
                return self._fetch_github_releases_atom(repo)
        except Exception:
            pass

        usable = [
            r for r in releases
            if isinstance(r, dict)
            and not r.get("draft")
            and (allow_prerelease or not r.get("prerelease"))
            and str(r.get("body") or "").strip()
        ]
        if latest_rel is not None:
            lat_tag = str(latest_rel.get("tag_name") or "")
            if not any(str(r.get("tag_name") or "") == lat_tag for r in usable):
                usable.insert(0, latest_rel)

        if not usable:
            return None

        # Prefer the newest release that actually has feature bullets (skips 1-line cherry-pick patches if prior minor has notes)
        chosen_idx = 0
        chosen_bullets: List[str] = []
        for idx, rel in enumerate(usable[:4]):
            ver = _norm_tag(rel)
            body = str(rel.get("body") or "")
            secs = extract_markdown_changelog_sections(f"## {ver}\n\n{body}", max_sections=1)
            bullets = secs.get(ver) or []
            if bullets and summarize_cli_insights(repo, "", ver, bullets, max_items=1, use_llm=False):
                chosen_idx = idx
                chosen_bullets = bullets
                break
        if not chosen_bullets:
            latest = usable[0]
            ver = _norm_tag(latest)
            secs = extract_markdown_changelog_sections(f"## {ver}\n\n{latest.get('body') or ''}", max_sections=1)
            chosen_bullets = secs.get(ver) or []
            chosen_idx = 0

        latest = usable[chosen_idx]
        new_ver = _norm_tag(latest)
        old_ver = _norm_tag(usable[chosen_idx + 1]) if chosen_idx + 1 < len(usable) else ""
        # Infer previous minor/patch label cleanly if `/releases/latest` was used without a second stable in top 20
        if not old_ver:
            m_cmp = re.search(r"/compare/(?:rust-|cli-)?v?([0-9]+\.[0-9]+\.[0-9A-Za-z._-]+)\.\.\.", str(latest.get("body") or ""))
            if m_cmp:
                old_ver = m_cmp.group(1)
        pub_at = str(latest.get("published_at") or latest.get("created_at") or datetime.now(timezone.utc).isoformat())
        html_url = str(latest.get("html_url") or f"https://github.com/{repo}/releases")
        return (old_ver, new_ver, chosen_bullets, pub_at, html_url)

    def _fetch_codex_alpha_upcoming(self) -> Optional[Tuple[str, str, List[str], str, str]]:
        """Extract upcoming unreleased features merged on openai/codex between latest stable and newest alpha."""
        try:
            req_lat = urllib.request.Request(
                "https://api.github.com/repos/openai/codex/releases/latest",
                headers=self._github_headers(),
            )
            with urllib.request.urlopen(req_lat, timeout=15) as resp:
                stable_rel = json.loads(resp.read().decode("utf-8"))
            req_rels = urllib.request.Request(
                "https://api.github.com/repos/openai/codex/releases?per_page=5",
                headers=self._github_headers(),
            )
            with urllib.request.urlopen(req_rels, timeout=15) as resp:
                top_rels = json.loads(resp.read().decode("utf-8"))
            stable_tag = str(stable_rel.get("tag_name") or "").strip()
            alpha_rel = next((r for r in (top_rels or []) if isinstance(r, dict) and r.get("prerelease") and r.get("tag_name")), None)
            if not stable_tag or not alpha_rel:
                return None
            alpha_tag = str(alpha_rel["tag_name"]).strip()
            cmp_url = f"https://api.github.com/repos/openai/codex/compare/{urllib.parse.quote(stable_tag)}...{urllib.parse.quote(alpha_tag)}"
            req_cmp = urllib.request.Request(cmp_url, headers=self._github_headers())
            with urllib.request.urlopen(req_cmp, timeout=15) as resp:
                cmp_doc = json.loads(resp.read().decode("utf-8"))
            commits = cmp_doc.get("commits") or []
            bullets: List[str] = []
            for c in reversed(commits):
                msg = str(((c.get("commit") or {}).get("message") or "")).splitlines()[0].strip()
                if not msg or msg.lower().startswith(("release ", "chore", "fix ", "fix:", "refactor", "test", "ci", "bump ", "merge ")):
                    continue
                low = msg.lower()
                if any(k in low for k in ("reasoning effort", "sixel", "paste multiple", "cloud tasks", "subagent model", "subagent concurrency", "bundled skill", "permissions` tool", "voice", "plugin", "mcp")):
                    clean_msg = re.sub(r"\s*\(#\d+\)\s*$", "", msg).strip()
                    bullets.append(clean_msg)
            if not bullets:
                return None
            old_ver = re.sub(r"^(?:rust-|cli-)?v?", "", stable_tag)
            new_ver = re.sub(r"^(?:rust-|cli-)?v?", "", alpha_tag)
            pub_at = str(alpha_rel.get("published_at") or datetime.now(timezone.utc).isoformat())
            html_url = str(alpha_rel.get("html_url") or f"https://github.com/openai/codex/compare/{stable_tag}...{alpha_tag}")
            return (old_ver, new_ver, bullets[:14], pub_at, html_url)
        except Exception:
            return None

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state: Dict[str, Any] = baselines.setdefault("cli_insights_baselines", {})
        changed = False
        cards: List[Dict[str, Any]] = []

        targets = [
            {
                "tool_slug": "claude-code",
                "tool_name": "Claude Code",
                "provider_slug": "anthropic",
                "provider_name": "Anthropic",
                "accent_color": "#f97316",
                "icon_slug": "anthropic",
                "evidence": "anthropics/claude-code CHANGELOG.md",
                "source_text": "official Anthropic Claude Code changelog.",
                "fetcher": self._fetch_claude_code_latest,
            },
            {
                "tool_slug": "codex",
                "tool_name": "OpenAI Codex CLI",
                "provider_slug": "openai",
                "provider_name": "OpenAI",
                "accent_color": "#10b981",
                "icon_slug": "openai",
                "evidence": "openai/codex GitHub Releases",
                "source_text": "official OpenAI Codex release notes.",
                "fetcher": lambda: self._fetch_github_releases_latest("openai/codex"),
            },
            {
                "tool_slug": "codex-alpha",
                "tool_name": "OpenAI Codex Alpha",
                "provider_slug": "openai",
                "provider_name": "OpenAI",
                "accent_color": "#10b981",
                "icon_slug": "openai",
                "evidence": "openai/codex alpha compare (unreleased main commits)",
                "source_text": "official OpenAI Codex alpha commit diff.",
                "fetcher": self._fetch_codex_alpha_upcoming,
            },
            {
                "tool_slug": "gemini-cli",
                "tool_name": "Gemini CLI",
                "provider_slug": "google",
                "provider_name": "Google",
                "accent_color": "#38bdf8",
                "icon_slug": "google",
                "evidence": "google-gemini/gemini-cli GitHub Releases",
                "source_text": "official Google Gemini CLI release notes.",
                "fetcher": lambda: self._fetch_github_releases_latest("google-gemini/gemini-cli"),
            },
        ]

        for tgt in targets:
            slug = tgt["tool_slug"]
            try:
                res = tgt["fetcher"]()
                if not res:
                    continue
                old_ver, new_ver, bullets, pub_at, link_url = res
                if not new_ver or not bullets:
                    continue
                prev = state.get(slug) if isinstance(state.get(slug), dict) else None
                if prev and prev.get("version") == new_ver and prev.get("card"):
                    cards.append(prev["card"])
                    continue

                is_initial_seed = prev is None
                eff_old = (prev.get("version") if prev else "") or old_ver
                prev_card = prev.get("card") if isinstance(prev, dict) else None
                prev_seen_bullets = {
                    str(b).strip().lower()
                    for b in (prev.get("seen_bullets") or [])
                    if str(b).strip()
                } if isinstance(prev, dict) else set()
                if prev_card and not prev_seen_bullets:
                    prev_seen_bullets = {
                        str(it.get("text") or "").strip().lower()
                        for it in (prev_card.get("cli_insights") or [])
                        if isinstance(it, dict) and str(it.get("text") or "").strip()
                    }

                eff_bullets = list(bullets)
                if slug == "codex-alpha" and prev_seen_bullets:
                    eff_bullets = [
                        b for b in bullets
                        if str(b).strip().lower() not in prev_seen_bullets
                    ]
                    if not eff_bullets:
                        # Cumulative stable...alpha compare had no newly merged feature commits since last alpha cut
                        state[slug] = {
                            **prev,
                            "version": new_ver,
                            "seen_bullets": sorted(prev_seen_bullets | {str(b).strip().lower() for b in bullets if str(b).strip()})[-80:],
                        }
                        changed = True
                        if prev_card:
                            cards.append(prev_card)
                        continue

                insights = summarize_cli_insights(
                    tool_name=tgt["tool_name"],
                    old_ver=eff_old,
                    new_ver=new_ver,
                    raw_bullets=eff_bullets,
                    max_items=3,
                )
                if not insights:
                    state[slug] = {
                        **(prev if isinstance(prev, dict) else {}),
                        "version": new_ver,
                        "detected_at": pub_at,
                        "seen_bullets": sorted(prev_seen_bullets | {str(b).strip().lower() for b in bullets if str(b).strip()})[-80:],
                    }
                    changed = True
                    if prev_card:
                        cards.append(prev_card)
                    continue

                def _insights_sig(items: List[Dict[str, str]]) -> List[Tuple[str, str]]:
                    return [
                        (str(it.get("topic") or "").strip().lower(), str(it.get("text") or "").strip().lower())
                        for it in (items or [])
                        if isinstance(it, dict)
                    ]

                if prev_card and _insights_sig(insights) == _insights_sig(prev_card.get("cli_insights") or []):
                    state[slug] = {
                        **prev,
                        "version": new_ver,
                        "seen_bullets": sorted(prev_seen_bullets | {str(b).strip().lower() for b in bullets if str(b).strip()})[-80:],
                    }
                    changed = True
                    cards.append(prev_card)
                    continue

                card = build_cli_insights_card(
                    tool_slug=slug,
                    tool_name=tgt["tool_name"],
                    provider_slug=tgt["provider_slug"],
                    provider_name=tgt["provider_name"],
                    accent_color=tgt["accent_color"],
                    old_version=eff_old,
                    new_version=new_ver,
                    insights=insights,
                    evidence=tgt["evidence"],
                    source_text=tgt["source_text"],
                    links=[{"label": f"{tgt['tool_name']} release notes", "url": link_url}],
                    detected_at=pub_at,
                    skip_discord=is_initial_seed,
                    icon_slug=tgt["icon_slug"],
                )
                state[slug] = {
                    "version": new_ver,
                    "detected_at": pub_at,
                    "card": card,
                    "seen_bullets": sorted(prev_seen_bullets | {str(b).strip().lower() for b in bullets if str(b).strip()})[-80:],
                }
                changed = True
                cards.append(card)
            except Exception as exc:
                print(f"[CliInsightsScanner] Error scanning {slug}: {exc}")

        if changed:
            _save_baselines(baselines)
        return cards


class NpmCliAndSdkScanner:
    """
    Scans official AI CLI & SDK packages on npm — including compiled native binaries
    (@anthropic-ai/claude-code-linux-x64 on latest/next, @openai/codex on linux-x64 & alpha-linux-x64)
    as well as JS/TS SDK tarballs (@google/genai, @anthropic-ai/sdk, openai).
    Persists extracted binary model catalogs in data/source_baselines.json for instant repeat scans
    and cross-checks against LiteLLM to prevent already-released models from firing false alerts.
    """

    PACKAGES = [
        {
            "pkg": "@anthropic-ai/claude-code-linux-x64",
            "mode": "claude_binary",
            "header": "CLAUDE CODE NATIVE BINARY DIFF · ANTHROPIC",
            "subtitle": "Verified Bun binary embedded model table comparison (latest + next)",
            "evidence": "@anthropic-ai/claude-code-linux-x64 binary model registry",
            "source_text": "official Anthropic Claude Code Linux x64 native binary tarball.",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
        },
        {
            "pkg": "@openai/codex",
            "mode": "codex_binary",
            "header": "OPENAI CODEX NATIVE BINARY DIFF · OPENAI",
            "subtitle": "Verified Rust binary embedded models JSON comparison (stable + alpha)",
            "evidence": "@openai/codex (-linux-x64 / alpha-linux-x64) embedded catalog",
            "source_text": "official OpenAI Codex Linux x64 native Rust binary tarball.",
            "provider_slug": "openai",
            "accent_color": "#10b981",
        },
        {
            "pkg": "@xai-official/grok-linux-x64",
            "mode": "grok_binary",
            "header": "XAI GROK BUILD NATIVE BINARY DIFF · XAI",
            "subtitle": "Verified Grok CLI Brotli Rust binary comparison (latest + alpha)",
            "evidence": "@xai-official/grok-linux-x64 (package/bin/grok.br)",
            "source_text": "official xAI Grok Build Linux x64 native CLI binary tarball.",
            "provider_slug": "xai",
            "accent_color": "#e2e8f0",
        },
        {
            "pkg": "@google/genai",
            "mode": "js_sdk",
            "header": "GOOGLE GENAI SDK DIFF · GOOGLE",
            "subtitle": "Verified official SDK package comparison",
            "evidence": "dist/index.d.ts / SDK bundle",
            "source_text": "official public npm registry tarball (@google/genai).",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
        },
        {
            "pkg": "@google/gemini-cli",
            "mode": "js_sdk",
            "header": "GEMINI CLI NPM DIFF · GOOGLE",
            "subtitle": "Verified official CLI package comparison (latest, preview, nightly)",
            "evidence": "@google/gemini-cli published package",
            "source_text": "official public npm registry tarball (@google/gemini-cli).",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
        },
        {
            "pkg": "@google/gemini-cli-core",
            "mode": "js_sdk",
            "header": "GEMINI CLI CORE NPM DIFF · GOOGLE",
            "subtitle": "Verified official CLI core model definitions (latest, preview, nightly)",
            "evidence": "@google/gemini-cli-core model configuration",
            "source_text": "official public npm registry tarball (@google/gemini-cli-core).",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
        },
        {
            "pkg": "openai",
            "mode": "js_sdk",
            "header": "OPENAI OFFICIAL SDK DIFF · OPENAI",
            "subtitle": "Verified official TypeScript SDK model union comparison",
            "evidence": "resources/shared.d.ts / SDK bundle",
            "source_text": "official public npm registry tarball (openai).",
            "provider_slug": "openai",
            "accent_color": "#10b981",
        },
        {
            "pkg": "@anthropic-ai/sdk",
            "mode": "js_sdk",
            "header": "ANTHROPIC OFFICIAL SDK DIFF · ANTHROPIC",
            "subtitle": "Verified official TypeScript SDK model union comparison",
            "evidence": "resources/messages.d.ts / SDK bundle",
            "source_text": "official public npm registry tarball (@anthropic-ai/sdk).",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
        },
        {
            "pkg": "@xai-official/sdk",
            "mode": "js_sdk",
            "header": "XAI OFFICIAL SDK DIFF · XAI",
            "subtitle": "Verified official SpaceXAI / xAI TypeScript SDK model union comparison",
            "evidence": "dist/models.d.ts / SDK bundle",
            "source_text": "official public npm registry tarball (@xai-official/sdk).",
            "provider_slug": "xai",
            "accent_color": "#e2e8f0",
        },
        {
            "pkg": "@github/copilot-sdk",
            "mode": "js_sdk",
            "header": "GITHUB COPILOT SDK DIFF · MICROSOFT / GITHUB",
            "subtitle": "Verified GitHub Copilot SDK generated RPC & model definitions",
            "evidence": "@github/copilot-sdk (dist/generated/rpc.d.ts)",
            "source_text": "official public npm registry tarball (@github/copilot-sdk).",
            "provider_slug": "openai",
            "accent_color": "#10b981",
        },
        {
            "pkg": "@qwen-code/qwen-code",
            "mode": "js_sdk",
            "header": "QWEN CODE CLI DIFF · ALIBABA QWEN",
            "subtitle": "Verified Qwen Code CLI npm package model registry comparison",
            "evidence": "@qwen-code/qwen-code published package",
            "source_text": "official public npm registry tarball (@qwen-code/qwen-code).",
            "provider_slug": "qwen",
            "accent_color": "#3b82f6",
        },
        {
            "pkg": "@anthropic-ai/claude-agent-sdk",
            "mode": "js_sdk",
            "header": "CLAUDE AGENT SDK DIFF · ANTHROPIC",
            "subtitle": "Verified Anthropic Claude Agent SDK TypeScript/JS bundle comparison",
            "evidence": "@anthropic-ai/claude-agent-sdk published package",
            "source_text": "official public npm registry tarball (@anthropic-ai/claude-agent-sdk).",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
        },
    ]

    def _extract_npm_tarball_models(self, pkg: str, version: str, tarball_url: str, mode: str, bin_cache: Dict[str, List[str]]) -> Set[str]:
        cache_id = f"{pkg}@{version}"
        if cache_id in bin_cache:
            return {m for m in bin_cache[cache_id] if not is_legacy_model_id(m)}

        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-zA-Z0-9._-]", "_", f"npm_v5_{pkg}_{version}")
        cache_file = CACHE_DIR / f"{slug}.json"
        if cache_file.exists():
            try:
                cached = {m for m in json.loads(cache_file.read_text(encoding="utf-8")) if not is_legacy_model_id(m)}
                if mode in {"claude_binary", "codex_binary", "grok_binary"}:
                    bin_cache[cache_id] = sorted(cached)
                return cached
            except Exception:
                pass

        timeout_s = 60 if mode in {"claude_binary", "codex_binary", "grok_binary"} else 20
        req = urllib.request.Request(tarball_url, headers={"User-Agent": "ModelPulse-Tracker/2.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            tar_bytes = resp.read()

        models: Set[str] = set()

        if mode == "claude_binary":
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.size > 1_000_000:
                        fobj = tf.extractfile(member)
                        if not fobj:
                            continue
                        data = re.sub(rb".[\x00-\x03]\x00\x80.{3}\x00", b"\n", fobj.read(), flags=re.DOTALL)
                        for m in re.finditer(rb'\{id:"(claude-[a-z0-9._-]+)",family:"[a-z0-9._-]+"', data):
                            mid = m.group(1).decode("utf-8", "ignore")
                            if not is_legacy_model_id(mid):
                                models.add(mid)
                        for m in re.finditer(rb'(?:us|global)\.anthropic\.(claude-[a-z0-9._-]+)', data):
                            mid = m.group(1).decode("utf-8", "ignore").split(":")[0]
                            if not is_legacy_model_id(mid):
                                models.add(mid)
            bin_cache[cache_id] = sorted(models)
        elif mode == "codex_binary":
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.size > 1_000_000:
                        fobj = tf.extractfile(member)
                        if not fobj:
                            continue
                        data = re.sub(rb".[\x00-\x03]\x00\x80.{3}\x00", b"\n", fobj.read(), flags=re.DOTALL)
                        for m in re.finditer(rb'\{\s*"slug":\s*"([a-z0-9._-]+)"', data):
                            mid = m.group(1).decode("utf-8", "ignore")
                            if not is_legacy_model_id(mid) and mid != "codex-auto-review":
                                models.add(mid)
            bin_cache[cache_id] = sorted(models)
        elif mode == "grok_binary":
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.name.endswith(".br") and member.size > 500_000:
                        fobj = tf.extractfile(member)
                        if not fobj:
                            continue
                        data = _decompress_brotli(fobj.read())
                        for m in re.finditer(
                            rb'[\"\'`\s](grok-(?:[456789]|imagine|voice)[a-z0-9._-]{0,30}|composer-[2345][a-z0-9._-]{0,20})(?=[\"\'`\s\[])',
                            data,
                        ):
                            raw_mid = m.group(1).decode("utf-8", "ignore").rstrip("._-")
                            cleaned = clean_go_model_id(raw_mid)
                            if cleaned and not is_legacy_model_id(cleaned):
                                models.add(cleaned)
            bin_cache[cache_id] = sorted(models)
        else:
            pattern = re.compile(
                r"[\"']((?:"
                r"claude-(?:opus|sonnet|haiku|fable|mythos|5|6)-[a-z0-9._-]{1,35}|"
                r"gpt-(?:[56789]|oss|image|audio|realtime|live|daybreak|rosalind|aurora|marigold|saffron)[a-z0-9._-]{0,35}|"
                r"o[56789]-(?:mini|preview|pro|deep-research)[a-z0-9._-]{0,25}|"
                r"codex-[a-z0-9._-]{2,25}|"
                r"grok-(?:[456789]|imagine|voice|build)[a-z0-9._-]{0,30}|"
                r"gemini-(?:[345]|omni|nano-banana)[a-z0-9._-]{1,35}|"
                r"imagen-[345][a-z0-9._-]{1,30}|"
                r"lyria-[2345][a-z0-9._-]{1,30}|"
                r"veo-[2345][a-z0-9._-]{1,30}|"
                r"seedance-[2345][a-z0-9._-]{1,30}|"
                r"seedream-[456][a-z0-9._-]{1,30}|"
                r"magi-[234][a-z0-9._-]{0,25}|"
                r"mai-(?:code|[234])[a-z0-9._-]{0,25}|"
                r"astra-cyber[a-z0-9._-]{0,25}|"
                r"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
                r"hyperion-(?:minimal|low|medium|high|base)|"
                r"fable-[567][a-z0-9._-]{0,20}|"
                r"composer-[2345][a-z0-9._-]{0,20}|"
                r"muse-(?:spark|wonder|ember|glimmer|image|voice-transcribe)-(?:\d+(?:\.\d+)+|open)(?:-(?:contributor|fast|mini|pro|preview|latest|exp))?|"
                r"swe-[23][a-z0-9._-]{1,25}"
                r"))[\"']"
            )
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.name.endswith((".js", ".mjs", ".cjs", ".d.ts")):
                        fobj = tf.extractfile(member)
                        if not fobj:
                            continue
                        text = fobj.read().decode("utf-8", "ignore")
                        for m in pattern.finditer(text):
                            cleaned = clean_go_model_id(m.group(1))
                            if cleaned:
                                models.add(cleaned)

        cache_file.write_text(json.dumps(sorted(models)), encoding="utf-8")
        return models

    def _select_versions_to_diff(self, cfg: Dict[str, str], meta: Dict[str, Any]) -> List[str]:
        mode = cfg.get("mode", "js_sdk")
        versions_dict = meta.get("versions", {})
        dist_tags = meta.get("dist-tags", {})
        times = meta.get("time", {})

        if mode in {"claude_binary", "grok_binary"}:
            stable_vers = [v for v in versions_dict.keys() if "-" not in v]
            stable_vers.sort(key=lambda v: times.get(v, ""))
            candidates = stable_vers[-2:] if len(stable_vers) >= 2 else stable_vers
            for tag in ("stable", "latest", "next", "alpha"):
                tv = dist_tags.get(tag)
                if tv and tv in versions_dict and tv not in candidates:
                    candidates.append(tv)
            candidates.sort(key=lambda v: times.get(v, ""))
            return candidates[-3:]

        if mode == "codex_binary":
            linux_stable = [
                v for v in versions_dict.keys()
                if v.endswith("-linux-x64") and "-alpha" not in v and "-beta" not in v
            ]
            linux_stable.sort(key=lambda v: times.get(v, ""))
            candidates = linux_stable[-2:] if len(linux_stable) >= 2 else linux_stable
            for tag in ("linux-x64", "alpha-linux-x64"):
                tv = dist_tags.get(tag)
                if tv and tv in versions_dict and tv not in candidates:
                    candidates.append(tv)
            candidates.sort(key=lambda v: times.get(v, ""))
            return candidates[-3:]

        all_versions = [v for v in versions_dict.keys() if "-" not in v] or list(versions_dict.keys())
        all_versions.sort(key=lambda version: times.get(version, ""))
        if len(all_versions) < 2:
            return []
        latest_ver = dist_tags.get("latest", all_versions[-1])
        latest_idx = all_versions.index(latest_ver) if latest_ver in all_versions else len(all_versions) - 1
        start_idx = max(1, latest_idx - 4)
        selected = list(all_versions[start_idx - 1 : latest_idx + 1])
        latest_ts = times.get(latest_ver, "")
        for pre_tag in ("prerelease", "preview", "nightly", "next", "beta", "alpha", "unstable"):
            pv = dist_tags.get(pre_tag)
            if pv and pv in versions_dict and pv not in selected:
                if not latest_ts or times.get(pv, "") >= latest_ts:
                    selected.append(pv)
        return selected

    def scan_package(self, cfg: Dict[str, str], bin_cache: Dict[str, List[str]], known_litellm: Set[str], observed: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        pkg = cfg["pkg"]
        mode = cfg.get("mode", "js_sdk")
        if pkg in {"@google/gemini-cli", "@google/gemini-cli-core"}:
            # Fast-path for @google/gemini-cli (whose full packument is >60 MB due to daily nightlies):
            # fetch only the 4 KB per-tag endpoints for latest, preview, and nightly.
            versions_dict = {}
            selected = []
            for tag in ("latest", "preview", "nightly"):
                try:
                    tmeta = _http_get_json(f"https://registry.npmjs.org/{pkg}/{tag}", timeout=10)
                    ver = tmeta.get("version")
                    if ver and ver not in versions_dict and tmeta.get("dist", {}).get("tarball"):
                        versions_dict[ver] = tmeta
                        selected.append(ver)
                except Exception:
                    pass
            times = {}
        else:
            meta = _http_get_json(f"https://registry.npmjs.org/{pkg}", timeout=15)
            versions_dict = meta.get("versions", {})
            selected = self._select_versions_to_diff(cfg, meta)
            times = meta.get("time", {})
        if not selected:
            return []

        cards: List[Dict[str, Any]] = []
        pkg_short = pkg.split("/")[-1].replace("-linux-x64", "").replace("-", " ").title()

        previous = observed.get(pkg) if observed is not None else None
        if previous is not None:
            prev_ver = previous["version"]
            prev_models = set(previous["models"])
            remaining = selected
        else:
            prev_ver = selected[0]
            prev_tar = versions_dict[prev_ver]["dist"]["tarball"]
            prev_models = self._extract_npm_tarball_models(pkg, prev_ver, prev_tar, mode, bin_cache)
            remaining = selected[1:]

        for curr_ver in remaining:
            curr_tar = versions_dict[curr_ver]["dist"]["tarball"]
            curr_models = self._extract_npm_tarball_models(pkg, curr_ver, curr_tar, mode, bin_cache)
            raw_added = sorted(curr_models - prev_models)
            # Cross-check binaries & xAI/Copilot/OpenAI/Anthropic SDKs against LiteLLM so previously released models (or CLI effort flags like grok-4.7-high-fast) never fire false alerts
            if (mode in {"claude_binary", "codex_binary", "grok_binary"} or pkg in {"@xai-official/sdk", "@github/copilot-sdk"}) and known_litellm:
                added = [
                    m for m in raw_added
                    if _canonical_model_slug(m) not in known_litellm
                    and _canonical_model_slug(re.sub(r"(?:-(?:xhigh|high|medium|low|fast|non-reasoning|reasoning))+$", "", m)) not in known_litellm
                ]
            else:
                added = raw_added

            if added:
                clean_prev = prev_ver.replace("-linux-x64", "")
                clean_curr = curr_ver.replace("-linux-x64", "")
                title = (
                    f"{pkg_short} ({infer_family_title(added)})"
                    if len(added) == 1
                    else f"{pkg_short} v{clean_curr} (+{len(added)} Models)"
                )
                cards.append(
                    {
                        "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"npm-{pkg}-{clean_prev}-{clean_curr}"),
                        "category": "cli-sdk-diff",
                        "scanner": "npm",
                        "header": cfg["header"],
                        "title": title,
                        "subtitle": cfg["subtitle"],
                        "build_label": "Package Diff",
                        "build_transition": f"{clean_prev} -> {clean_curr}",
                        "old_version": clean_prev,
                        "new_version": clean_curr,
                        "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in added],
                        "evidence": cfg["evidence"],
                        "source_text": cfg["source_text"],
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": cfg["header"].split("·")[-1].strip(),
                        "provider_slug": cfg["provider_slug"],
                        "accent_color": cfg["accent_color"],
                        "links": [
                            {"label": "Public npm feed", "url": f"https://www.npmjs.com/package/{pkg}?activeTab=versions"},
                            {"label": "Official tarball", "url": curr_tar},
                        ],
                        "detected_at": times.get(curr_ver, datetime.now(timezone.utc).isoformat()),
                    }
                )
            prev_ver = curr_ver
            prev_models |= curr_models

        if observed is not None:
            observed[pkg] = {"version": prev_ver, "models": sorted(prev_models)}
        return cards

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        bin_cache: Dict[str, List[str]] = dict(baselines.get("npm_binary_models", {}))
        orig_cache_keys = set(bin_cache.keys())
        observed: Dict[str, Any] = dict(baselines.get("npm_observed_models", {}))
        known_litellm = {_canonical_model_slug(k) for k in baselines.get("litellm_keys", [])}

        cards: List[Dict[str, Any]] = []
        for cfg in self.PACKAGES:
            try:
                cards.extend(self.scan_package(cfg, bin_cache, known_litellm, observed))
            except Exception as exc:
                print(f"[NpmScanner] Warning ({cfg['pkg']}): {exc}")

        # Keep only the latest 6 cached binary versions per package so source_baselines.json stays tiny
        if set(bin_cache.keys()) != orig_cache_keys or observed != baselines.get("npm_observed_models", {}):
            trimmed: Dict[str, List[str]] = {}
            by_pkg: Dict[str, List[str]] = {}
            for k in sorted(bin_cache.keys()):
                p = k.rsplit("@", 1)[0]
                by_pkg.setdefault(p, []).append(k)
            for p, keys in by_pkg.items():
                for k in keys[-6:]:
                    trimmed[k] = bin_cache[k]
            baselines["npm_binary_models"] = trimmed
            baselines["npm_observed_models"] = observed
            _save_baselines(baselines)

        return cards


class HuggingFaceOpenSourceScanner:
    """
    Monitors premier open-source AI labs on Hugging Face Hub and emits one card per newly
    published public model repository (diffed against data/source_baselines.json -> hf_seen_repos).
    Filters out synthetic dataset/eval exports and repos created more than MAX_AGE_DAYS ago.
    """

    WATCHED_ORGS = [
        ("moonshotai", "MOONSHOT · KIMI", "kimi", "#6366f1"),
        ("deepseek-ai", "DEEPSEEK AI", "deepseek", "#06b6d4"),
        ("Qwen", "QWEN · ALIBABA", "qwen", "#a855f7"),
        ("zai-org", "Z.AI · ZHIPU GLM", "zai", "#14b8a6"),
        ("MiniMaxAI", "MINIMAX", "minimax", "#ec4899"),
        ("XiaomiMiMo", "XIAOMI MIMO", "opensource", "#f97316"),
        ("stepfun-ai", "STEPFUN AI", "opensource", "#0ea5e9"),
        ("tencent", "TENCENT HUNYUAN", "opensource", "#3b82f6"),
        ("ByteDance-Seed", "BYTEDANCE SEED", "bytedance", "#06b6d4"),
        ("sand-ai", "SAND AI · MAGI", "sandai", "#f43f5e"),
        ("mistralai", "MISTRAL AI", "mistral", "#f59e0b"),
        ("nvidia", "NVIDIA", "nvidia", "#84cc16"),
        ("google", "GOOGLE OPEN MODELS", "google", "#38bdf8"),
        ("allenai", "ALLENAI · OLMO / MOLMO", "opensource", "#ec4899"),
        ("meta-llama", "META LLAMA", "meta", "#3b82f6"),
        ("openai", "OPENAI", "openai", "#10a37f"),
        ("xai-org", "XAI", "xai", "#e2e8f0"),
        ("microsoft", "MICROSOFT", "microsoft", "#0078d4"),
        ("CohereLabs", "COHERE", "cohere", "#39594d"),
        ("perplexity-ai", "PERPLEXITY", "perplexity", "#0ea5e9"),
        ("inclusionAI", "ANT GROUP", "opensource", "#1677ff"),
        ("meituan-longcat", "MEITUAN LONGCAT", "opensource", "#facc15"),
        ("baidu", "BAIDU", "opensource", "#2932e1"),
        ("ibm-granite", "IBM GRANITE", "opensource", "#0f62fe"),
        ("apple", "APPLE", "opensource", "#a3a3a3"),
        ("black-forest-labs", "BLACK FOREST LABS", "opensource", "#e5e7eb"),
        ("stabilityai", "STABILITY AI", "opensource", "#8b5cf6"),
        ("LiquidAI", "LIQUID AI", "opensource", "#22d3ee"),
        ("ai21labs", "AI21 LABS", "opensource", "#f472b6"),
        ("internlm", "INTERNLM", "opensource", "#2563eb"),
        ("openbmb", "OPENBMB · MINICPM", "opensource", "#f97316"),
        ("Wan-AI", "ALIBABA WAN", "opensource", "#7c3aed"),
        ("rednote-hilab", "REDNOTE", "opensource", "#ef4444"),
        ("cloudflare", "CLOUDFLARE", "opensource", "#f38020"),
        ("NousResearch", "NOUS RESEARCH", "opensource", "#a855f7"),
        ("Lightricks", "LIGHTRICKS · LTX", "opensource", "#f43f5e"),
        ("BAAI", "BAAI", "opensource", "#2563eb"),
        ("fishaudio", "FISH AUDIO", "opensource", "#06b6d4"),
        ("arcee-ai", "ARCEE AI", "opensource", "#10b981"),
        ("RekaAI", "REKA AI", "opensource", "#6366f1"),
        ("kyutai", "KYUTAI", "opensource", "#ec4899"),
        ("reflectionai", "REFLECTION AI", "opensource", "#8b5cf6"),
        ("poolsideai", "POOLSIDE AI", "opensource", "#0ea5e9"),
        ("thinkingmachines", "THINKING MACHINES", "thinkingmachines", "#e2e8f0"),
        ("EssentialAI", "ESSENTIAL AI", "opensource", "#14b8a6"),
    ]

    NOISE_REPO_RE = re.compile(
        r"(?:sdg-export|libero|laughter|scfm-dataselection|prompt-guard|test-repo|dummy|probe)",
        re.IGNORECASE,
    )

    MAX_AGE_DAYS = 90
    BACKFILL_DAYS = 14
    MIRROR_MIN_AGE_GAP_DAYS = 14
    MAX_CARDS_PER_ORG = 5
    MAX_SEEN_PER_ORG = 400

    def _is_existing_hf_mirror(
        self,
        repo_id: str,
        created_at: str,
        hf_hdrs: Optional[Dict[str, str]] = None,
    ) -> bool:
        """
        Return True when another Hugging Face repo with the exact same lowercase repo name
        already existed >MIRROR_MIN_AGE_GAP_DAYS earlier (e.g. an official org re-uploading
        byte-for-byte weights originally published months earlier under a researcher's account).
        Fail-open on network errors so genuine launches are never dropped.
        """
        if not repo_id or "/" not in repo_id or not created_at:
            return False
        short_name = repo_id.split("/")[-1].strip()
        if len(short_name) < 4:
            return False
        try:
            curr_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if curr_dt.tzinfo is None:
                curr_dt = curr_dt.replace(tzinfo=timezone.utc)
        except Exception:
            return False
        cutoff_dt = curr_dt - timedelta(days=self.MIRROR_MIN_AGE_GAP_DAYS)
        try:
            url = (
                f"https://huggingface.co/api/models?search={urllib.parse.quote(short_name)}"
                f"&sort=createdAt&direction=1&limit=10"
            )
            rows = _http_get_json(url, timeout=8, extra_headers=hf_hdrs)
            if not isinstance(rows, list):
                return False
            short_low = short_name.lower()
            repo_low = repo_id.lower()
            for row in rows:
                if not isinstance(row, dict):
                    continue
                other_id = str(row.get("id") or "").strip()
                if not other_id or other_id.lower() == repo_low or "/" not in other_id:
                    continue
                if other_id.split("/")[-1].strip().lower() != short_low:
                    continue
                other_created = str(row.get("createdAt") or "").strip()
                if not other_created:
                    continue
                try:
                    other_dt = datetime.fromisoformat(other_created.replace("Z", "+00:00"))
                    if other_dt.tzinfo is None:
                        other_dt = other_dt.replace(tzinfo=timezone.utc)
                    if other_dt <= cutoff_dt:
                        return True
                except Exception:
                    continue
        except Exception:
            return False
        return False

    def _list_org_repos(self, org: str) -> Dict[str, Dict[str, Any]]:
        """Union of the newest-created and most-recently-modified public repos of an org."""
        repos: Dict[str, Dict[str, Any]] = {}
        hf_tok = (os.environ.get("HF_TOKEN") or "").strip()
        hf_hdrs = {"Authorization": f"Bearer {hf_tok}"} if hf_tok else None
        for sort_key in ("createdAt", "lastModified"):
            url = f"https://huggingface.co/api/models?author={urllib.parse.quote(org)}&sort={sort_key}&direction=-1&limit=30"
            items = _http_get_json(url, timeout=12, extra_headers=hf_hdrs)
            for entry in items if isinstance(items, list) else []:
                rid = entry.get("id", "")
                if rid:
                    repos.setdefault(rid, entry)
        return repos

    def _repo_card(
        self,
        org: str,
        label: str,
        slug: str,
        color: str,
        entry: Dict[str, Any],
        now_iso: str,
        prev_checked_at: str = "",
        first_run: bool = False,
        now_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        repo_id = entry["id"]
        short_name = repo_id.split("/")[-1]
        created_at = str(entry.get("createdAt") or "")
        created_date = created_at[:10]
        pipeline = entry.get("pipeline_tag") or "model"
        org_flip = False
        notes: List[str] = []
        if not first_run and created_at and now_dt is not None:
            try:
                created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                if created_dt.tzinfo is None:
                    created_dt = created_dt.replace(tzinfo=timezone.utc)
                if (now_dt - created_dt).total_seconds() > 6 * 3600:
                    org_flip = True
                    notes.append(f"Private repository flipped public (created {created_date}, first listed {now_iso[:10]}).")
            except Exception:
                pass
        card: Dict[str, Any] = {
            "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"hf-{repo_id}"),
            "category": "open-source",
            "scanner": "huggingface",
            "header": f"HUGGING FACE NEW REPO · {label}",
            "title": short_name.replace("-", " "),
            "subtitle": f"Newly published public model repository ({org})",
            "build_label": "Repo",
            "build_transition": f"Created {created_date} ({pipeline})",
            "models": [{"id": repo_id, "name": f"{short_name} ({pipeline})"}],
            "evidence": "huggingface.co/api/models",
            "source_text": f"official {org} Hugging Face organization feed.",
            "disclaimer_1": "Repository became publicly visible since the previous scan.",
            "disclaimer_2": "Public weights / model cards published directly by the organization.",
            "provider_name": label,
            "provider_slug": slug,
            "accent_color": color,
            "links": [
                {"label": "Hugging Face Repo", "url": f"https://huggingface.co/{repo_id}"},
                {"label": f"{org} Hub Feed", "url": f"https://huggingface.co/{org}"},
            ],
            "detected_at": now_iso,
        }
        if created_at:
            card["created_at"] = created_at
        if not first_run:
            if prev_checked_at:
                card["prior_absent_at"] = prev_checked_at
            if org_flip:
                card["org_listing_flip"] = True
            if notes:
                card["card_notes"] = notes
            card["evidence_diff"] = _format_evidence_diff(
                f"huggingface.co/{org}",
                prev_checked_at,
                now_iso,
                [f"repo: {repo_id}", f"pipeline: {pipeline}", f"createdAt: {created_at or created_date}"],
            )
        return card

    def scan(self) -> List[Dict[str, Any]]:
        listings: Dict[str, Dict[str, Dict[str, Any]]] = {}
        with ThreadPoolExecutor(max_workers=5) as pool:
            fut_map = {pool.submit(self._list_org_repos, org_info[0]): org_info[0] for org_info in self.WATCHED_ORGS}
            for fut in as_completed(fut_map):
                try:
                    listings[fut_map[fut]] = fut.result()
                except Exception as exc:
                    print(f"[HFScanner] Warning ({fut_map[fut]}): {exc}")

        baselines = _load_baselines()
        baselines.pop("hf_seen_repos", None)
        seen_all: Dict[str, List[str]] = baselines.setdefault("hf_seen_repos_v2", {})
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        prev_checked_at = str(baselines.get("hf_last_checked_at") or "").strip()
        cutoff = (now - timedelta(days=self.MAX_AGE_DAYS)).isoformat()
        backfill_cutoff = (now - timedelta(days=self.BACKFILL_DAYS)).isoformat()
        cards: List[Dict[str, Any]] = []

        for org, label, slug, color in self.WATCHED_ORGS:
            repos = listings.get(org)
            if not repos:
                continue
            first_run = org not in seen_all
            seen = seen_all.setdefault(org, [])
            seen_set = set(seen)
            fresh = [
                e for rid, e in repos.items()
                if rid not in seen_set
                and not self.NOISE_REPO_RE.search(rid)
                and (e.get("createdAt") or "") >= cutoff
            ]
            fresh.sort(key=lambda e: e.get("createdAt") or "", reverse=True)
            deferred: Set[str] = set()
            if not first_run:
                hf_tok = (os.environ.get("HF_TOKEN") or "").strip()
                hf_hdrs = {"Authorization": f"Bearer {hf_tok}"} if hf_tok else None
                emitted = 0
                deferred_list: List[str] = []
                for e in fresh:
                    if emitted >= self.MAX_CARDS_PER_ORG:
                        deferred_list.append(e["id"])
                        continue
                    if self._is_existing_hf_mirror(e["id"], str(e.get("createdAt") or ""), hf_hdrs=hf_hdrs):
                        print(f"[HFScanner] Skipping org mirror of older HF repo: {e['id']}")
                        continue
                    cards.append(
                        self._repo_card(
                            org, label, slug, color, e, now_iso,
                            prev_checked_at=prev_checked_at, first_run=False, now_dt=now,
                        )
                    )
                    emitted += 1
                # Over the cap: leave unseen so the next scan shows them instead of dropping them
                deferred = set(deferred_list)
            else:
                # First sight: show the last 14 days of repos with their real creation time, without alerting
                for e in [e for e in fresh if (e.get("createdAt") or "") >= backfill_cutoff][: self.MAX_CARDS_PER_ORG]:
                    card = self._repo_card(org, label, slug, color, e, e["createdAt"], first_run=True, now_dt=now)
                    card["backfill"] = True
                    cards.append(card)
            seen.extend(rid for rid in repos if rid not in seen_set and rid not in deferred)
            seen_all[org] = seen[-self.MAX_SEEN_PER_ORG:]

        should_stamp = bool(cards) or not prev_checked_at
        if not should_stamp and prev_checked_at:
            try:
                prev_dt = datetime.fromisoformat(prev_checked_at.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                should_stamp = (now - prev_dt).total_seconds() >= 900
            except Exception:
                should_stamp = True
        if should_stamp and listings:
            baselines["hf_last_checked_at"] = now_iso

        _save_baselines(baselines)
        return cards


class KimiCodeAndRouterScanner:
    """
    Scans Kimi Code remote config / migration endpoints (cdn.kimi.com, code.kimi.com),
    vLLM's official model architecture registry (registry.py), and OpenRouter's live
    /api/v1/models registry.
    """

    KIMI_MIGRATION_URL = "https://cdn.kimi.com/kimi-code-tips/kimi_cli/migration.json"
    OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models?output_modalities=all"
    OPENROUTER_MODELS_FALLBACK_URL = "https://openrouter.ai/api/v1/models"
    OPENROUTER_FRONTEND_URL = "https://openrouter.ai/api/frontend/models"
    ZAI_GATEWAY_PRICING_URL = "https://api.zai.is/api/pricing"
    VLLM_REGISTRY_URL = "https://raw.githubusercontent.com/vllm-project/vllm/main/vllm/model_executor/models/registry.py"

    COMMUNITY_RE = re.compile(r"(?:uncensored|abliterat|heretic|roleplay|nsfw|venice-edition)", re.IGNORECASE)
    KIMI_ID_RE = re.compile(r"\b(kimi-[a-z0-9][a-z0-9._-]{1,40}|k[2-9](?:\.[0-9]+)?(?:-[a-z0-9._-]{1,30})?)\b")
    VLLM_ARCH_RE = re.compile(r'^\s*"([A-Z][A-Za-z0-9_]{3,90})":\s*\(', re.MULTILINE)

    @staticmethod
    def _format_openrouter_pricing(pricing_obj: Any) -> str:
        return _format_gateway_pricing(pricing_obj, per_million=False)

    @staticmethod
    def _extract_openrouter_modalities(m: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        arch = m.get("architecture") if isinstance(m.get("architecture"), dict) else {}
        in_mods = [str(x).lower().strip() for x in (arch.get("input_modalities") or m.get("input_modalities") or []) if str(x).strip()]
        out_mods = [str(x).lower().strip() for x in (arch.get("output_modalities") or m.get("output_modalities") or []) if str(x).strip()]
        if not in_mods and not out_mods:
            mod_str = str(arch.get("modality") or "").strip()
            if "->" in mod_str:
                lhs, rhs = mod_str.split("->", 1)
                in_mods = [p.strip().lower() for p in lhs.split("+") if p.strip()]
                out_mods = [p.strip().lower() for p in rhs.split("+") if p.strip()]
        return in_mods, out_mods

    def _scan_openrouter(self, baselines: Dict[str, Any], now_iso: str) -> List[Dict[str, Any]]:
        """Poll OpenRouter /api/v1/models?output_modalities=all (+ /api/frontend/models for early slugs, metadata diffs, and confirmed removals)."""
        cards: List[Dict[str, Any]] = []
        by_id: Dict[str, Dict[str, Any]] = {}
        prev_checked_at = str(baselines.get("openrouter_last_checked_at") or "").strip()
        try:
            or_key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
            or_hdrs = {"Authorization": f"Bearer {or_key}"} if or_key else None
            try:
                or_data = _http_get_json(self.OPENROUTER_MODELS_URL, timeout=12, extra_headers=or_hdrs)
            except Exception:
                or_data = _http_get_json(self.OPENROUTER_MODELS_FALLBACK_URL, timeout=12, extra_headers=or_hdrs)
            models_list = or_data.get("data", []) if isinstance(or_data, dict) else []
            if len(models_list) < 50:
                raise ValueError(f"OpenRouter returned only {len(models_list)} models")
            by_id = {
                m.get("id", ""): m for m in models_list
                if m.get("id") and not self.COMMUNITY_RE.search(f"{m.get('id', '')} {m.get('name', '')}")
            }
            baselines.pop("openrouter_models", None)
            all_mod_seeded = bool(baselines.get("openrouter_all_modalities_seeded"))
            prev_live = list(baselines.get("openrouter_live_prev") or [])
            prev_live_set = set(prev_live)
            prev_meta: Dict[str, Dict[str, Any]] = {
                str(k): dict(v) for k, v in (baselines.get("openrouter_model_meta") or {}).items()
                if isinstance(v, dict)
            }
            is_meta_seed = "openrouter_model_meta" not in baselines
            added = self._new_ids(baselines, "openrouter_models_v2", set(by_id))
            baselines["openrouter_all_modalities_seeded"] = True
            backfill = added is None
            if backfill:
                week_ago = time.time() - 14 * 86400
                added = sorted(
                    (mid for mid, m in by_id.items() if (m.get("created") or 0) >= week_ago),
                    key=lambda k: -(by_id[k].get("created") or 0),
                )
            elif not all_mod_seeded and added:
                # One-time migration to ?output_modalities=all: silently absorb older pre-existing non-text models
                recent_cutoff = time.time() - 48 * 3600
                added = [
                    mid for mid in added
                    if (by_id[mid].get("created") or 0) >= recent_cutoff
                ]
            for mid in added[:15]:
                m = by_id[mid]
                mname = m.get("name", mid)
                ctx_len = int(m.get("context_length") or 0)
                ctx_k = ctx_len // 1000
                in_mods, out_mods = self._extract_openrouter_modalities(m)
                price_str = self._format_openrouter_pricing(m.get("pricing"))
                prov_prefix = mid.split("/")[0].upper() if "/" in mid else "OPENROUTER"
                prov_meta = infer_provider(mid)
                model_entry: Dict[str, Any] = {
                    "id": mid,
                    "name": f"{mname} ({ctx_k}k context window)" if ctx_k else mname,
                }
                if ctx_len > 0:
                    model_entry["context_length"] = ctx_len
                if in_mods:
                    model_entry["input_modalities"] = in_mods
                if out_mods:
                    model_entry["output_modalities"] = out_mods
                if price_str:
                    model_entry["pricing"] = price_str
                card: Dict[str, Any] = {
                    "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"openrouter-model-{mid}"),
                    "category": "cli-sdk-diff",
                    "scanner": "openrouter",
                    "header": f"OPENROUTER LIVE REGISTRY · {prov_prefix}",
                    "title": mname,
                    "subtitle": "Newly registered model endpoint on OpenRouter (/api/v1/models?output_modalities=all)",
                    "build_label": "Endpoint ID",
                    "build_transition": mid,
                    "models": [model_entry],
                    "evidence": "openrouter.ai/api/v1/models?output_modalities=all",
                    "source_text": "official public OpenRouter /api/v1/models JSON registry.",
                    "disclaimer_1": "New model IDs frequently appear in router registries hours before public announcements.",
                    "disclaimer_2": "Publicly listed API model identifier, modalities, and context length specification.",
                    "provider_name": prov_prefix,
                    "provider_slug": prov_meta["slug"],
                    "accent_color": prov_meta["color"],
                    "links": [
                        {"label": "OpenRouter Model Page", "url": f"https://openrouter.ai/{mid}"},
                        {"label": "OpenRouter Models API", "url": self.OPENROUTER_MODELS_URL},
                    ],
                    "detected_at": datetime.fromtimestamp(m["created"], timezone.utc).isoformat() if backfill else now_iso,
                    **({"backfill": True} if backfill else {}),
                }
                if not backfill:
                    if prev_checked_at:
                        card["prior_absent_at"] = prev_checked_at
                    diff_added = [f"id: {mid}"]
                    if ctx_len > 0:
                        diff_added.append(f"context_length: {ctx_len:,}")
                    if price_str:
                        diff_added.append(f"pricing: {price_str}")
                    if in_mods or out_mods:
                        diff_added.append(f"modalities: {'+'.join(in_mods or ['text'])} -> {'+'.join(out_mods or ['text'])}")
                    card["evidence_diff"] = _format_evidence_diff("openrouter.ai/api/v1/models", prev_checked_at, now_iso, diff_added)
                if ctx_len > 0:
                    card["context_length"] = ctx_len
                if in_mods:
                    card["input_modalities"] = in_mods
                if out_mods:
                    card["output_modalities"] = out_mods
                if price_str:
                    card["pricing"] = price_str
                cards.append(card)

            # Build compact metadata snapshot & emit metadata diffs (context length, pricing, modalities)
            curr_meta: Dict[str, Dict[str, Any]] = {}
            diff_cards = 0
            for mid, m in by_id.items():
                ctx_len = int(m.get("context_length") or 0)
                in_mods, out_mods = self._extract_openrouter_modalities(m)
                price_str = self._format_openrouter_pricing(m.get("pricing"))
                curr_meta[mid] = {
                    "context_length": ctx_len,
                    "pricing": price_str,
                    "in": in_mods,
                    "out": out_mods,
                }
                if (
                    not is_meta_seed
                    and not backfill
                    and diff_cards < 10
                    and mid in prev_meta
                    and not is_legacy_model_id(mid.split("/")[-1])
                ):
                    pm = prev_meta[mid]
                    changes: List[Dict[str, str]] = []
                    rem_lines: List[str] = []
                    add_lines: List[str] = []
                    old_ctx = int(pm.get("context_length") or 0)
                    if old_ctx > 0 and ctx_len > 0 and ctx_len != old_ctx:
                        changes.append({"field": "context_length", "before": f"{old_ctx:,}", "after": f"{ctx_len:,}"})
                        rem_lines.append(f"context_length: {old_ctx:,}")
                        add_lines.append(f"context_length: {ctx_len:,}")
                    old_price = str(pm.get("pricing") or "")
                    if old_price and price_str and price_str != old_price:
                        changes.append({"field": "pricing", "before": old_price, "after": price_str})
                        rem_lines.append(f"pricing: {old_price}")
                        add_lines.append(f"pricing: {price_str}")
                    old_out = [str(x) for x in (pm.get("out") or [])]
                    added_out = [x for x in out_mods if x not in old_out]
                    if old_out and added_out:
                        changes.append({"field": "output_modalities", "before": ",".join(old_out), "after": ",".join(out_mods)})
                        rem_lines.append(f"output_modalities: {', '.join(old_out)}")
                        add_lines.append(f"output_modalities: {', '.join(out_mods)}")
                    if changes:
                        diff_cards += 1
                        mname = m.get("name", mid)
                        prov_prefix = mid.split("/")[0].upper() if "/" in mid else "OPENROUTER"
                        prov_meta = infer_provider(mid)
                        sig = hashlib.sha256(f"{mid}|{'|'.join(add_lines)}".encode("utf-8")).hexdigest()[:8]
                        summary_chg = ", ".join(f"{c['field']}: {c['before']} -> {c['after']}" for c in changes)
                        diff_card: Dict[str, Any] = {
                            "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"openrouter-diff-{mid}-{sig}"),
                            "category": "cli-sdk-diff",
                            "scanner": "openrouter-diff",
                            "header": f"OPENROUTER SPEC & PRICING DIFF · {prov_prefix}",
                            "title": f"{mname} Spec Diff",
                            "subtitle": f"Model specification or pricing changed on OpenRouter ({summary_chg})",
                            "build_label": "Metadata Diff",
                            "build_transition": summary_chg[:120],
                            "models": [{
                                "id": mid,
                                "name": mname,
                                **({"context_length": ctx_len} if ctx_len > 0 else {}),
                                **({"pricing": price_str} if price_str else {}),
                                **({"input_modalities": in_mods} if in_mods else {}),
                                **({"output_modalities": out_mods} if out_mods else {}),
                            }],
                            "evidence": "openrouter.ai/api/v1/models?output_modalities=all",
                            "source_text": "official public OpenRouter /api/v1/models JSON registry.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": prov_prefix,
                            "provider_slug": prov_meta["slug"],
                            "accent_color": prov_meta["color"],
                            "is_metadata_diff": True,
                            "skip_discord": True,
                            "metadata_changes": changes,
                            "evidence_diff": _format_evidence_diff(
                                f"openrouter.ai/api/v1/models ({mid})",
                                prev_checked_at,
                                now_iso,
                                add_lines,
                                rem_lines,
                            ),
                            **({"prior_absent_at": prev_checked_at} if prev_checked_at else {}),
                            "links": [{"label": "OpenRouter Model Page", "url": f"https://openrouter.ai/{mid}"}],
                            "detected_at": now_iso,
                        }
                        if ctx_len > 0:
                            diff_card["context_length"] = ctx_len
                        if in_mods:
                            diff_card["input_modalities"] = in_mods
                        if out_mods:
                            diff_card["output_modalities"] = out_mods
                        if price_str:
                            diff_card["pricing"] = price_str
                        cards.append(diff_card)

            if curr_meta != prev_meta:
                baselines["openrouter_model_meta"] = curr_meta

            # Confirmed model removals (requires 2 consecutive misses + >=85% payload completeness guard)
            missing_counts: Dict[str, int] = {
                str(k): int(v) for k, v in (baselines.get("openrouter_missing_counts") or {}).items()
            }
            removed_seen: Set[str] = set(baselines.get("openrouter_removed_seen") or [])
            curr_live_sorted = sorted(by_id.keys())
            curr_live_set = set(curr_live_sorted)
            if not backfill and prev_live_set and len(by_id) >= max(50, int(len(prev_live_set) * 0.85)):
                # OpenRouter catalog removals are intentionally suppressed (noisy :batch/:tee/legacy churn).
                baselines["openrouter_live_prev"] = curr_live_sorted
                baselines.pop("openrouter_missing_counts", None)
                if removed_seen:
                    baselines["openrouter_removed_seen"] = sorted(removed_seen)[-500:]
            elif not prev_live_set:
                baselines["openrouter_live_prev"] = curr_live_sorted

            should_stamp = bool(cards) or not prev_checked_at
            if not should_stamp and prev_checked_at:
                try:
                    prev_dt = datetime.fromisoformat(prev_checked_at.replace("Z", "+00:00"))
                    if prev_dt.tzinfo is None:
                        prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                    should_stamp = (datetime.fromisoformat(now_iso.replace("Z", "+00:00")) - prev_dt).total_seconds() >= 900
                except Exception:
                    should_stamp = True
            if should_stamp:
                baselines["openrouter_last_checked_at"] = now_iso
        except Exception as exc:
            print(f"[OpenRouterScanner] Note (cloud-only if behind corporate proxy): {exc}")

        # Secondary early-signal check: OpenRouter frontend catalog (staged / preview slugs)
        try:
            fe_doc = _http_get_json(self.OPENROUTER_FRONTEND_URL, timeout=10)
            fe_rows = fe_doc.get("data", []) if isinstance(fe_doc, dict) else []
            if len(fe_rows) >= 50:
                fe_by_slug: Dict[str, Dict[str, Any]] = {}
                for row in fe_rows:
                    if not isinstance(row, dict):
                        continue
                    slug = str(row.get("slug") or row.get("id") or "").strip()
                    name = str(row.get("name") or slug).strip()
                    if slug and not self.COMMUNITY_RE.search(f"{slug} {name}"):
                        fe_by_slug[slug] = row
                fe_added = self._new_ids(baselines, "openrouter_frontend_models", set(fe_by_slug))
                v1_seen = set(baselines.get("openrouter_models_v2") or []) | set(by_id)
                if fe_added:
                    for slug in [s for s in fe_added if s not in v1_seen and not is_legacy_model_id(s.split("/")[-1])][:10]:
                        row = fe_by_slug[slug]
                        mname = str(row.get("name") or slug).strip()
                        ctx_len = int(row.get("context_length") or 0)
                        in_mods, out_mods = self._extract_openrouter_modalities(row)
                        ep = row.get("endpoint") if isinstance(row.get("endpoint"), dict) else {}
                        price_str = self._format_openrouter_pricing(ep.get("pricing") or row.get("pricing"))
                        prov_prefix = slug.split("/")[0].upper() if "/" in slug else "OPENROUTER"
                        prov_meta = infer_provider(slug)
                        model_entry = {"id": slug, "name": mname}
                        if ctx_len > 0:
                            model_entry["context_length"] = ctx_len
                        if in_mods:
                            model_entry["input_modalities"] = in_mods
                        if out_mods:
                            model_entry["output_modalities"] = out_mods
                        card = {
                            "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"openrouter-frontend-{slug}"),
                            "category": "cli-sdk-diff",
                            "scanner": "openrouter",
                            "header": f"OPENROUTER FRONTEND CATALOG · {prov_prefix}",
                            "title": mname,
                            "subtitle": "Early staged model slug spotted in openrouter.ai/api/frontend/models",
                            "build_label": "Frontend Slug",
                            "build_transition": slug,
                            "models": [model_entry],
                            "evidence": "openrouter.ai/api/frontend/models",
                            "source_text": "public OpenRouter frontend catalog JSON.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": prov_prefix,
                            "provider_slug": prov_meta["slug"],
                            "accent_color": prov_meta["color"],
                            "links": [{"label": "OpenRouter Model Page", "url": f"https://openrouter.ai/{slug}"}],
                            "detected_at": now_iso,
                            **({"prior_absent_at": prev_checked_at} if prev_checked_at else {}),
                            "evidence_diff": _format_evidence_diff(
                                "openrouter.ai/api/frontend/models",
                                prev_checked_at,
                                now_iso,
                                [f"slug: {slug}", f"name: {mname}"],
                            ),
                        }
                        if ctx_len > 0:
                            card["context_length"] = ctx_len
                        if in_mods:
                            card["input_modalities"] = in_mods
                        if out_mods:
                            card["output_modalities"] = out_mods
                        if price_str:
                            card["pricing"] = price_str
                        cards.append(card)
        except Exception:
            pass

        return cards

    def _scan_zai_gateway(self, baselines: Dict[str, Any], now_iso: str) -> List[Dict[str, Any]]:
        """Poll zAI multi-vendor gateway catalog (api.zai.is/api/pricing) for newly added frontier text/image/video/audio models."""
        cards: List[Dict[str, Any]] = []
        prev_checked_at = str(baselines.get("zai_gateway_last_checked_at") or "").strip()
        try:
            payload = _http_get_json(self.ZAI_GATEWAY_PRICING_URL, timeout=12)
            rows = payload.get("data", []) if isinstance(payload, dict) else []
            if len(rows) < 10:
                raise ValueError(f"zai.is pricing returned only {len(rows)} models")

            vendor_by_id: Dict[int, str] = {}
            for v in (payload.get("vendors") or []):
                if isinstance(v, dict) and v.get("id") is not None and v.get("name"):
                    try:
                        vendor_by_id[int(v["id"])] = str(v["name"]).strip()
                    except Exception:
                        pass

            by_id: Dict[str, Dict[str, Any]] = {}
            for m in rows:
                if not isinstance(m, dict):
                    continue
                mid = str(m.get("model_name") or "").strip()
                if not mid or self.COMMUNITY_RE.search(f"{mid} {m.get('display_name', '')}"):
                    continue
                by_id[mid] = m

            added = self._new_ids(baselines, "zai_gateway_models", set(by_id))
            baselines["zai_gateway_last_checked_at"] = now_iso
            if not added:
                return cards

            for mid in added[:12]:
                m = by_id[mid]
                mname = str(m.get("display_name") or humanize_model_id(mid)).strip()
                caps = m.get("capabilities") if isinstance(m.get("capabilities"), dict) else {}
                ctx_len = int(caps.get("context_window") or 0)
                ctx_k = ctx_len // 1000
                in_mods = [str(x).lower().strip() for x in (caps.get("input_modalities") or []) if str(x).strip()]
                out_mods = [str(x).lower().strip() for x in (caps.get("output_modalities") or []) if str(x).strip()]
                ep_types = [str(x).strip() for x in (m.get("supported_endpoint_types") or []) if str(x).strip()]
                vid = m.get("vendor_id")
                vendor_name = vendor_by_id.get(int(vid)) if isinstance(vid, (int, float)) else None
                prov_meta = infer_provider(mid)
                if prov_meta["slug"] == "openrouter" and vendor_name:
                    prov_meta = infer_provider(f"{vendor_name.lower().replace(' ', '')}/{mid}")
                prov_label = (vendor_name or prov_meta["name"]).upper()

                model_entry: Dict[str, Any] = {
                    "id": mid,
                    "name": f"{mname} ({ctx_k}k context window)" if ctx_k else mname,
                }
                if ctx_len > 0:
                    model_entry["context_length"] = ctx_len
                if in_mods:
                    model_entry["input_modalities"] = in_mods
                if out_mods:
                    model_entry["output_modalities"] = out_mods

                diff_added = [f"model_name: {mid}", f"display_name: {mname}"]
                if vendor_name:
                    diff_added.append(f"vendor: {vendor_name}")
                if ctx_len > 0:
                    diff_added.append(f"context_window: {ctx_len:,}")
                if in_mods or out_mods:
                    diff_added.append(f"modalities: {'+'.join(in_mods or ['text'])} -> {'+'.join(out_mods or ['text'])}")
                if ep_types:
                    diff_added.append(f"endpoints: {', '.join(ep_types[:5])}")

                card: Dict[str, Any] = {
                    "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"zai-gateway-model-{mid}"),
                    "category": "cli-sdk-diff",
                    "scanner": "zai-gateway",
                    "header": f"ZAI.IS MULTI-LAB GATEWAY · {prov_label}",
                    "title": mname,
                    "subtitle": "Newly listed model in zai.is unified gateway catalog (/api/pricing)",
                    "build_label": "Gateway Model ID",
                    "build_transition": mid,
                    "models": [model_entry],
                    "evidence": "api.zai.is/api/pricing",
                    "source_text": "public zai.is /api/pricing JSON model catalog (ByteDance, Sand AI, Google, OpenAI, Moonshot, MiniMax, xAI).",
                    "disclaimer_1": "Third-party unified API gateway listing; verify first-party lab rollout separately.",
                    "disclaimer_2": "Public gateway metadata (modalities, context window, supported endpoint types).",
                    "provider_name": prov_label,
                    "provider_slug": prov_meta["slug"],
                    "accent_color": prov_meta["color"],
                    "links": [
                        {"label": "zai.is Models Catalog", "url": "https://zai.is/pricing"},
                        {"label": "zai.is Pricing API", "url": self.ZAI_GATEWAY_PRICING_URL},
                    ],
                    "detected_at": now_iso,
                    **({"prior_absent_at": prev_checked_at} if prev_checked_at else {}),
                    "evidence_diff": _format_evidence_diff("api.zai.is/api/pricing", prev_checked_at, now_iso, diff_added),
                }
                if ctx_len > 0:
                    card["context_length"] = ctx_len
                if in_mods:
                    card["input_modalities"] = in_mods
                if out_mods:
                    card["output_modalities"] = out_mods
                cards.append(card)
        except Exception as exc:
            print(f"[zAIGatewayScanner] Warning: {exc}")
        return cards

    def scan_openrouter_only(self) -> List[Dict[str, Any]]:
        """Fast-lane OpenRouter poll (~1s) without downloading vLLM registry or Kimi CDN."""
        baselines = _load_baselines()
        now_iso = datetime.now(timezone.utc).isoformat()
        cards = self._scan_openrouter(baselines, now_iso)
        _save_baselines(baselines)
        return cards

    @staticmethod
    def _new_ids(baselines: Dict[str, Any], key: str, current: Set[str]) -> Optional[List[str]]:
        """Diff against a baseline set. Returns None on first sight (silent seed), else the new IDs."""
        prev = baselines.get(key)
        baselines[key] = sorted(current | set(prev or []))
        if prev is None:
            return None
        return sorted(current - set(prev))

    def scan(self) -> List[Dict[str, Any]]:
        cards: List[Dict[str, Any]] = []
        baselines = _load_baselines()
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Kimi Code remote migration config: alert on newly referenced Kimi model IDs
        try:
            data = _http_get_json(self.KIMI_MIGRATION_URL, timeout=10)
            blob = json.dumps(data)
            ids = {m.lower() for m in self.KIMI_ID_RE.findall(blob)}
            added = self._new_ids(baselines, "kimi_migration_ids", ids)
            if added:
                ver = (data.get("migration", {}) if isinstance(data, dict) else {}).get("version", "latest")
                cards.append(
                    {
                        "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"kimi-code-config-{ver}-{'-'.join(added)[:60]}"),
                        "category": "cli-sdk-diff",
                        "scanner": "kimi-code",
                        "header": "KIMI CODE CONFIG DIFF · MOONSHOT AI",
                        "title": infer_family_title(added),
                        "subtitle": "New model IDs referenced in Kimi Code remote migration manifest",
                        "build_label": "Kimi Code Config",
                        "build_transition": f"migration.json @ {ver}",
                        "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in added[:10]],
                        "evidence": "cdn.kimi.com/kimi-code-tips/kimi_cli/migration.json",
                        "source_text": "official Kimi Code CDN config fetched by Kimi Code CLI at startup.",
                        "disclaimer_1": "Remote model-switching rules often reference models before announcement.",
                        "disclaimer_2": "Remote config identifiers. Does not confirm public rollout.",
                        "provider_name": "MOONSHOT · KIMI",
                        "provider_slug": "kimi",
                        "accent_color": "#6366f1",
                        "links": [
                            {"label": "Kimi Code Migration Feed", "url": self.KIMI_MIGRATION_URL},
                            {"label": "Moonshot AI Hugging Face", "url": "https://huggingface.co/moonshotai"},
                        ],
                        "detected_at": now_iso,
                    }
                )
        except Exception as exc:
            print(f"[KimiScanner] Note (cloud-only if behind corporate proxy): {exc}")

        # 2. vLLM model architecture registry: new model classes land here before weight drops
        try:
            vllm_txt = _http_get_text(self.VLLM_REGISTRY_URL, timeout=12)
            archs = set(self.VLLM_ARCH_RE.findall(vllm_txt))
            if len(archs) < 50:
                raise ValueError(f"registry.py parse returned only {len(archs)} architectures")
            added = self._new_ids(baselines, "vllm_archs", archs)
            if added:
                cards.append(
                    {
                        "id": "vllm-arch-" + hashlib.sha256(",".join(added).encode("utf-8")).hexdigest()[:10],
                        "category": "open-source",
                        "scanner": "vllm-registry",
                        "header": "VLLM OFFICIAL MODEL REGISTRY · ARCHITECTURE DIFF",
                        "title": f"New Engine Architecture: {added[0]}" + (f" (+{len(added) - 1} more)" if len(added) > 1 else ""),
                        "subtitle": "New model_executor/models/registry.py architecture declarations",
                        "build_label": "Registry File",
                        "build_transition": "vllm/model_executor/models/registry.py",
                        "models": [{"id": a, "name": a} for a in added[:10]],
                        "evidence": "vllm-project/vllm/main/vllm/model_executor/models/registry.py",
                        "source_text": "official vLLM model architecture registry.",
                        "disclaimer_1": "Tracks only model architecture class registrations in registry.py.",
                        "disclaimer_2": "Open-source labs register their architecture classes here prior to weight drops.",
                        "provider_name": "VLLM REGISTRY",
                        "provider_slug": "opensource",
                        "accent_color": "#8b5cf6",
                        "links": [
                            {"label": "vLLM registry.py", "url": self.VLLM_REGISTRY_URL},
                            {"label": "Supported Models Docs", "url": "https://docs.vllm.ai/en/latest/models/supported_models.html"},
                        ],
                        "detected_at": now_iso,
                    }
                )
        except Exception as exc:
            print(f"[vLLMRegistryScanner] Warning: {exc}")

        # 3. OpenRouter /api/v1/models?output_modalities=all (+ /api/frontend/models)
        cards.extend(self._scan_openrouter(baselines, now_iso))

        # 4. zAI.is multi-vendor gateway catalog (ByteDance Seedance/Seedream, Sand AI MAGI, Google media, OpenAI image)
        cards.extend(self._scan_zai_gateway(baselines, now_iso))

        _save_baselines(baselines)
        return cards


class DocsAndGlobalRegistryScanner:
    """
    Scans & diffs official API Documentation (Cursor, Anthropic, Google Gemini, GCP Vertex AI,
    AWS Bedrock, xAI Grok), models.dev global registry, and LiteLLM's master
    model_prices_and_context_window.json against data/source_baselines.json.
    """

    DOCS_TARGETS = [
        {
            "key": "cursor-docs",
            "url": "https://cursor.com/docs/models-and-pricing.md",
            "header": "CURSOR IDE DOCS & MODEL FEED · CURSOR / XAI",
            "title": "Cursor IDE Models & Pricing Catalog",
            "evidence": "cursor.com/docs/models-and-pricing.md",
            "source_text": "official Cursor IDE Markdown models & pricing catalog.",
            "provider_slug": "xai",
            "accent_color": "#e2e8f0",
            "link_url": "https://cursor.com/docs/models-and-pricing",
        },
        {
            "key": "anthropic-platform-docs",
            "url": "https://platform.claude.com/docs/en/models/overview.md",
            "header": "ANTHROPIC PLATFORM MODELS DOCS · ANTHROPIC",
            "title": "Anthropic Platform Models Overview",
            "evidence": "platform.claude.com/docs/en/models/overview.md",
            "source_text": "official Anthropic Platform Markdown models overview.",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
            "link_url": "https://platform.claude.com/docs/en/models/overview",
        },
        {
            "key": "anthropic-api-release-notes",
            "url": "https://platform.claude.com/docs/en/release-notes/overview.md",
            "header": "ANTHROPIC PLATFORM RELEASE NOTES · ANTHROPIC",
            "title": "Anthropic Platform API Release Notes",
            "evidence": "platform.claude.com/docs/en/release-notes/overview.md",
            "source_text": "official Anthropic Claude Platform Markdown release notes.",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
            "link_url": "https://platform.claude.com/docs/en/release-notes/overview",
        },
        {
            "key": "openai-models-all-md",
            "url": "https://developers.openai.com/api/docs/models/all.md",
            "header": "OPENAI DEVELOPER MODELS CATALOG · OPENAI",
            "title": "OpenAI Official Models Markdown Index",
            "evidence": "developers.openai.com/api/docs/models/all.md",
            "source_text": "official OpenAI API Markdown model catalog.",
            "provider_slug": "openai",
            "accent_color": "#10b981",
            "link_url": "https://developers.openai.com/api/docs/models/all",
        },
        {
            "key": "openai-api-changelog",
            "url": "https://developers.openai.com/api/docs/changelog.md",
            "header": "OPENAI API CHANGELOG · OPENAI",
            "title": "OpenAI Official API Changelog",
            "evidence": "developers.openai.com/api/docs/changelog.md",
            "source_text": "official OpenAI API & Platform Markdown changelog.",
            "provider_slug": "openai",
            "accent_color": "#10b981",
            "link_url": "https://platform.openai.com/docs/changelog",
        },
        {
            "key": "gemini-docs",
            "url": "https://ai.google.dev/gemini-api/docs/models",
            "header": "GEMINI API DOCS RADAR · GOOGLE",
            "title": "Gemini API Official Models Page",
            "evidence": "ai.google.dev/gemini-api/docs/models",
            "source_text": "official Google AI for Developers Gemini API documentation.",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "link_url": "https://ai.google.dev/gemini-api/docs/models",
        },
        {
            "key": "gemini-api-changelog",
            "url": "https://aistudio.google.com/docs/changelog.md",
            "header": "GEMINI API CHANGELOG · GOOGLE",
            "title": "Google AI Studio Gemini API Changelog",
            "evidence": "aistudio.google.com/docs/changelog.md",
            "source_text": "official Google AI Studio / Gemini API Markdown changelog.",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "link_url": "https://aistudio.google.com/docs/changelog",
        },
        {
            "key": "google-aistudio-llms-txt",
            "url": "https://ai.google.dev/gemini-api/docs/llms.txt",
            "header": "GOOGLE AI STUDIO DOCS INDEX · GOOGLE",
            "title": "Google AI Studio Live Model Docs Index",
            "evidence": "ai.google.dev/gemini-api/docs/llms.txt",
            "source_text": "official Google AI Studio live llms.txt Markdown index.",
            "provider_slug": "google",
            "accent_color": "#eab308",
            "link_url": "https://ai.google.dev/gemini-api/docs/models",
        },
        {
            "key": "meta-dev-docs",
            "url": "https://dev.meta.ai/docs/overview",
            "header": "META MODEL API DOCS · META",
            "title": "Meta Model API Official Docs (dev.meta.ai)",
            "evidence": "dev.meta.ai/docs/overview",
            "source_text": "official Meta Superintelligence Labs Model API documentation.",
            "provider_slug": "meta",
            "accent_color": "#0082fb",
            "link_url": "https://dev.meta.ai/docs/overview",
        },
        {
            "key": "gcp-vertex-models",
            "url": "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/models",
            "header": "GCP VERTEX AI MODELS DOCS · GOOGLE CLOUD",
            "title": "GCP Vertex AI Generative Models",
            "evidence": "cloud.google.com/vertex-ai/generative-ai/docs/learn/models",
            "source_text": "official Google Cloud Vertex AI Models documentation (Gemini, Imagen, Veo, Claude, Llama).",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "link_url": "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/models",
        },
        {
            "key": "gcp-vertex-versions",
            "url": "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions",
            "header": "GCP VERTEX AI MODEL VERSIONS · GOOGLE CLOUD",
            "title": "GCP Vertex AI Model Versions & Lifecycle",
            "evidence": "cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions",
            "source_text": "official Google Cloud Vertex AI model versions & endpoint table.",
            "provider_slug": "google",
            "accent_color": "#38bdf8",
            "link_url": "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions",
        },
        {
            "key": "aws-bedrock-models",
            "url": "https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html",
            "header": "AWS BEDROCK SUPPORTED MODELS · AWS CLOUD",
            "title": "AWS Bedrock Foundation Models",
            "evidence": "docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html",
            "source_text": "official AWS Bedrock supported foundation models documentation.",
            "provider_slug": "anthropic",
            "accent_color": "#f59e0b",
            "link_url": "https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html",
        },
        {
            "key": "xai-docs",
            "url": "https://docs.x.ai/developers/models.md",
            "header": "XAI GROK API DOCS RADAR · XAI",
            "title": "xAI Grok Official Models Catalog",
            "evidence": "docs.x.ai/developers/models.md",
            "source_text": "official xAI developer Markdown models & pricing catalog.",
            "provider_slug": "xai",
            "accent_color": "#e2e8f0",
            "link_url": "https://docs.x.ai/developers/models",
        },
        {
            "key": "xai-api-release-notes",
            "url": "https://docs.x.ai/developers/release-notes.md",
            "header": "XAI API RELEASE NOTES · XAI",
            "title": "xAI API Official Release Notes",
            "evidence": "docs.x.ai/developers/release-notes.md",
            "source_text": "official xAI developer Markdown release notes.",
            "provider_slug": "xai",
            "accent_color": "#e2e8f0",
            "link_url": "https://docs.x.ai/developers/release-notes",
        },
        {
            "key": "azure-foundry-direct",
            "url": "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure",
            "header": "AZURE AI FOUNDRY DIRECT MODELS · MICROSOFT / OPENAI",
            "title": "Azure AI Foundry Direct Models Catalog",
            "evidence": "learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure",
            "source_text": "official Microsoft Azure AI Foundry direct models & deployment catalog.",
            "provider_slug": "openai",
            "accent_color": "#10b981",
            "link_url": "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure",
        },
        {
            "key": "azure-foundry-partners",
            "url": "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-from-partners",
            "header": "AZURE AI FOUNDRY PARTNER MODELS · MICROSOFT / ANTHROPIC",
            "title": "Azure AI Foundry Partner Models Catalog",
            "evidence": "learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-from-partners",
            "source_text": "official Microsoft Azure AI Foundry partner models catalog (Anthropic Claude, xAI, Mistral).",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
            "link_url": "https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-from-partners",
        },
    ]

    MODELS_DEV_URL = "https://models.dev/api.json?type=all"
    LITELLM_JSON_URL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"

    def scan(self) -> List[Dict[str, Any]]:
        cards: List[Dict[str, Any]] = []
        baselines = _load_baselines()
        baselines_changed = False

        # 1. Scan models.dev global coding & frontier model catalog for newest releases
        primary_mdev_providers = {
            "openai", "anthropic", "google", "google-vertex", "google-vertex-anthropic",
            "xai", "deepseek", "moonshotai", "moonshotai-cn", "alibaba", "alibaba-cn",
            "zai", "zhipuai", "minimax", "minimax-cn", "mistral", "meta", "nvidia",
            "cohere", "amazon-bedrock", "azure", "github-copilot", "opencode", "perplexity",
            "stepfun", "xiaomi", "tencent", "bytedance",
        }
        community_tune_re = re.compile(
            r"(?:uncensored|abliterat|heretic|roleplay|nsfw|venice-edition)",
            re.IGNORECASE,
        )
        try:
            mdev = _http_get_json(self.MODELS_DEV_URL, timeout=15)
            if isinstance(mdev, dict):
                all_mdev_keys: Set[str] = set()
                all_canonical_ids: Set[str] = set()
                key_meta: Dict[str, Dict[str, str]] = {}
                recent_cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")

                for prov_id, prov in mdev.items():
                    if not isinstance(prov, dict) or "models" not in prov:
                        continue
                    pname = prov.get("name", prov_id)
                    for mid, minfo in prov["models"].items():
                        if not isinstance(minfo, dict):
                            continue
                        full_key = f"{prov_id}/{mid}"
                        all_mdev_keys.add(full_key)
                        canon = (minfo.get("canonical_model_id") or mid.split("/")[-1]).strip().lower()
                        all_canonical_ids.add(canon)
                        rel_date = (minfo.get("release_date") or "").strip()
                        mname = minfo.get("name", mid)
                        key_meta[full_key] = {
                            "prov_id": prov_id,
                            "pname": pname,
                            "mid": mid,
                            "name": mname,
                            "canonical": canon,
                            "release_date": rel_date,
                        }

                prev_mdev = set(baselines.get("models_dev", []))
                prev_canon = set(baselines.get("models_dev_canonical", []))
                if not prev_canon and prev_mdev:
                    for pk in prev_mdev:
                        if pk in key_meta:
                            prev_canon.add(key_meta[pk]["canonical"])
                        else:
                            prev_canon.add(pk.split("/")[-1].lower())

                raw_new_mdev = sorted(all_mdev_keys - prev_mdev) if prev_mdev else []
                newly_added_mdev: List[Dict[str, str]] = []
                for fk in raw_new_mdev:
                    meta = key_meta.get(fk, {})
                    canon = meta.get("canonical", fk.split("/")[-1].lower())
                    rdate = meta.get("release_date", "")
                    prov_id = meta.get("prov_id", "")
                    mname = meta.get("name", fk)
                    # Strictly require official primary providers (ignores nano-gpt, poe, venice, etc.)
                    if prov_id not in primary_mdev_providers:
                        continue
                    if community_tune_re.search(f"{fk} {mname}"):
                        continue
                    if rdate and rdate < recent_cutoff:
                        continue
                    if canon not in prev_canon or not rdate:
                        label_date = f" · release: {rdate}" if rdate else " · unannounced"
                        newly_added_mdev.append({
                            "id": fk,
                            "name": f"{mname} ({meta.get('pname', prov_id)}{label_date})",
                        })

                if all_mdev_keys and (all_mdev_keys != prev_mdev or all_canonical_ids != prev_canon):
                    baselines["models_dev"] = sorted(all_mdev_keys)
                    baselines["models_dev_canonical"] = sorted(all_canonical_ids)
                    baselines_changed = True

                if newly_added_mdev:
                    sig = hashlib.sha256(",".join(m["id"] for m in newly_added_mdev[:8]).encode("utf-8")).hexdigest()[:8]
                    cards.append(
                        {
                            "id": f"models-dev-diff-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "models-dev",
                            "header": "MODELS.DEV GLOBAL REGISTRY DIFF · OPENCODE / SST",
                            "title": f"{len(newly_added_mdev)} New Model(s) Added to models.dev",
                            "subtitle": "Verified newly added canonical model definitions in models.dev/api.json",
                            "build_label": "Registry Diff",
                            "build_transition": f"+{len(newly_added_mdev)} new canonical model(s)",
                            "models": newly_added_mdev[:8],
                            "evidence": "models.dev/api.json",
                            "source_text": "official models.dev global AI coding model registry.",
                            "disclaimer_1": "Filtered by canonical_model_id and release_date to exclude 3rd-party reseller re-listings of older models.",
                            "disclaimer_2": "Public registry specifications (context limits, pricing, tool-call support).",
                            "provider_name": "MODELS.DEV",
                            "provider_slug": "modelsdev",
                            "accent_color": "#10b981",
                            "links": [
                                {"label": "models.dev API", "url": self.MODELS_DEV_URL},
                                {"label": "models.dev Catalog", "url": "https://models.dev"},
                            ],
                            "detected_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
        except Exception as exc:
            print(f"[DocsScanner] models.dev warning: {exc}")

        previously_released_litellm = {
            _canonical_model_slug(pk) for pk in baselines.get("litellm_keys", [])
        }

        # 2. Scan Cursor Docs, Anthropic Docs, OpenAI Docs, Google Gemini Docs, GCP Vertex AI, AWS Bedrock, xAI Docs
        for tgt in self.DOCS_TARGETS:
            try:
                raw_html = _http_get_text(tgt["url"], timeout=12)
                found_ids = sorted(extract_models_from_text(raw_html))
                if not found_ids:
                    continue
                # v2 keys: switching to the whitelist-free extractor re-seeds silently instead of flooding
                baselines.pop(tgt["key"], None)
                bkey = f"docs_v2:{tgt['key']}"
                prev_ids = set(baselines.get(bkey, []))
                raw_added = sorted(set(found_ids) - prev_ids) if prev_ids else []
                added_ids = [
                    m for m in raw_added
                    if _canonical_model_slug(m) not in previously_released_litellm and not is_legacy_model_id(m)
                ]
                if set(found_ids) != prev_ids:
                    baselines[bkey] = found_ids
                    baselines_changed = True

                if added_ids:
                    sig = hashlib.sha256(",".join(added_ids).encode("utf-8")).hexdigest()[:8]
                    cards.append(
                        {
                            "id": f"docs-diff-{tgt['key']}-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "docs-radar",
                            "header": tgt["header"],
                            "title": f"New Model Spotted in {tgt['title']}",
                            "subtitle": "Verified live API documentation diff",
                            "build_label": "Docs Diff",
                            "build_transition": f"+{len(added_ids)} new identifier(s)",
                            "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in added_ids[:8]],
                            "evidence": tgt["evidence"],
                            "source_text": tgt["source_text"],
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": tgt["header"].split("·")[-1].strip(),
                            "provider_slug": tgt["provider_slug"],
                            "accent_color": tgt["accent_color"],
                            "links": [
                                {"label": "Official Docs Page", "url": tgt["link_url"]},
                                {"label": "Raw Docs Feed", "url": tgt["url"]},
                            ],
                            "detected_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
            except Exception as exc:
                print(f"[DocsScanner] Warning ({tgt['key']}): {exc}")

        # 3. Structured Pre-Release Radar: GitHub SDK main/master TypeScript Unions, llms.txt Model Routes & Botocore Bedrock
        structured_probes = [
            {
                "key": "gh_openai_sdk_union",
                "url": "https://raw.githubusercontent.com/openai/openai-node/master/src/resources/shared.ts",
                "kind": "ts_union_openai",
                "header": "OPENAI SDK GITHUB MASTER DIFF · OPENAI",
                "title_prefix": "New OpenAI Model Merged to SDK Master",
                "evidence": "openai/openai-node (src/resources/shared.ts ChatModel / ResponsesModel)",
                "link_url": "https://github.com/openai/openai-node/commits/master/src/resources/shared.ts",
                "provider_slug": "openai",
                "accent_color": "#10b981",
            },
            {
                "key": "gh_anthropic_sdk_union",
                "url": "https://raw.githubusercontent.com/anthropics/anthropic-sdk-typescript/main/src/resources/messages/messages.ts",
                "kind": "ts_union_anthropic",
                "header": "ANTHROPIC SDK GITHUB MAIN DIFF · ANTHROPIC",
                "title_prefix": "New Claude Model Merged to SDK Main",
                "evidence": "anthropics/anthropic-sdk-typescript (src/resources/messages/messages.ts Model)",
                "link_url": "https://github.com/anthropics/anthropic-sdk-typescript/commits/main/src/resources/messages/messages.ts",
                "provider_slug": "anthropic",
                "accent_color": "#f97316",
            },
            {
                "key": "gh_xai_sdk_union",
                "url": "https://raw.githubusercontent.com/xai-org/xai-sdk-ts/main/src/models.ts",
                "kind": "ts_union_xai",
                "header": "XAI SDK GITHUB MAIN DIFF · XAI",
                "title_prefix": "New Grok Model Merged to xAI SDK Main",
                "evidence": "xai-org/xai-sdk-ts (src/models.ts KnownModelId)",
                "link_url": "https://github.com/xai-org/xai-sdk-ts/commits/main/src/models.ts",
                "provider_slug": "xai",
                "accent_color": "#e2e8f0",
            },
            {
                "key": "cursor_llms_model_routes",
                "url": "https://cursor.com/llms.txt",
                "kind": "cursor_doc_routes",
                "header": "CURSOR MODEL ROUTE SCOUT · CURSOR / XAI",
                "title_prefix": "New Model Route Staged on Cursor",
                "evidence": "cursor.com/llms.txt (/docs/models/*.md)",
                "link_url": "https://cursor.com/docs/models-and-pricing",
                "provider_slug": "xai",
                "accent_color": "#e2e8f0",
            },
            {
                "key": "openai_llms_model_routes",
                "url": "https://developers.openai.com/api/docs/models/all.md",
                "kind": "openai_doc_routes",
                "header": "OPENAI DOCS ROUTE SCOUT · OPENAI",
                "title_prefix": "New Model Doc Page Staged on OpenAI",
                "evidence": "developers.openai.com/api/docs/models/*.md",
                "link_url": "https://developers.openai.com/api/docs/models/all",
                "provider_slug": "openai",
                "accent_color": "#10b981",
            },
            {
                "key": "anthropic_llms_model_routes",
                "url": "https://platform.claude.com/llms.txt",
                "kind": "anthropic_doc_routes",
                "header": "ANTHROPIC LLMS.TXT & SITEMAP SCOUT · ANTHROPIC",
                "title_prefix": "New Claude Model Doc Page Staged on Anthropic",
                "evidence": "platform.claude.com/llms.txt & sitemap.xml (/docs/en/models/*)",
                "link_url": "https://platform.claude.com/docs/en/models/overview",
                "provider_slug": "anthropic",
                "accent_color": "#f97316",
            },
            {
                "key": "google_aistudio_model_routes",
                "url": "https://aistudio.google.com/llms.txt",
                "kind": "google_aistudio_routes",
                "header": "GOOGLE AI STUDIO MODEL ROUTE SCOUT · GOOGLE",
                "title_prefix": "New Model Doc Page Staged on AI Studio",
                "evidence": "aistudio.google.com/llms.txt (/docs/models/*.md)",
                "link_url": "https://aistudio.google.com/docs/models",
                "provider_slug": "google",
                "accent_color": "#38bdf8",
            },
            {
                "key": "xai_grok_llms_routes",
                "url": "https://docs.grok.com/llms.txt",
                "kind": "xai_grok_llms_routes",
                "header": "XAI / GROK BUILD DOCS ROUTE SCOUT · XAI",
                "title_prefix": "New Model Route Staged on docs.grok.com",
                "evidence": "docs.grok.com/llms.txt (/developers/grok-*.md, /models/*.md, /help/models-and-usage/*.md)",
                "link_url": "https://docs.grok.com/llms.txt",
                "provider_slug": "xai",
                "accent_color": "#e2e8f0",
            },
            {
                "key": "botocore_bedrock_models",
                "url": "https://raw.githubusercontent.com/boto/botocore/develop/botocore/data/bedrock/2023-04-20/service-2.json",
                "kind": "botocore_bedrock",
                "header": "AWS BOTOCORE BEDROCK STAGING · AWS / MULTI-LAB",
                "title_prefix": "New Bedrock Model ID in AWS Botocore",
                "evidence": "boto/botocore (botocore/data/bedrock/2023-04-20/service-2.json)",
                "link_url": "https://github.com/boto/botocore/commits/develop/botocore/data/bedrock",
                "provider_slug": "anthropic",
                "accent_color": "#f59e0b",
            },
            {
                "key": "aws_bedrock_model_cards",
                "url": "https://docs.aws.amazon.com/bedrock/latest/userguide/model-cards.html",
                "kind": "bedrock_model_cards",
                "header": "AWS BEDROCK MODEL CARDS · AWS / MULTI-LAB",
                "title_prefix": "New Model Card on AWS Bedrock",
                "evidence": "docs.aws.amazon.com/bedrock/latest/userguide/model-cards.html",
                "link_url": "https://docs.aws.amazon.com/bedrock/latest/userguide/model-cards.html",
                "provider_slug": "amazon",
                "accent_color": "#f59e0b",
            },
            {
                "key": "gh_openai_codex_models_json",
                "url": "https://raw.githubusercontent.com/openai/codex/main/codex-rs/models-manager/models.json",
                "kind": "codex_models_json",
                "header": "OPENAI CODEX GITHUB MAIN DIFF · OPENAI",
                "title_prefix": "New Model Slug Merged to OpenAI Codex Main",
                "evidence": "openai/codex (codex-rs/models-manager/models.json)",
                "link_url": "https://github.com/openai/codex/commits/main/codex-rs/models-manager/models.json",
                "provider_slug": "openai",
                "accent_color": "#10b981",
            },
            {
                "key": "anthropic_sitemap_routes",
                "url": "https://www.anthropic.com/sitemap.xml",
                "kind": "anthropic_sitemap",
                "header": "ANTHROPIC CMS SITEMAP SCOUT · ANTHROPIC",
                "title_prefix": "New Claude Model Route Indexed in Sitemap",
                "evidence": "anthropic.com/sitemap.xml (root /claude-*, /claude/*, /news/*, /research/*)",
                "link_url": "https://www.anthropic.com/sitemap.xml",
                "provider_slug": "anthropic",
                "accent_color": "#f97316",
            },
            {
                "key": "openai_sitemap_routes",
                "url": "https://openai.com/sitemap.xml/release/",
                "kind": "openai_sitemap",
                "header": "OPENAI RELEASE SITEMAP SCOUT · OPENAI",
                "title_prefix": "New OpenAI Release Route Indexed in Sitemap",
                "evidence": "openai.com/sitemap.xml/release/ & /publication/",
                "link_url": "https://openai.com/sitemap.xml/release/",
                "provider_slug": "openai",
                "accent_color": "#10b981",
            },
            {
                "key": "ms_copilot_waza_evals_v2",  # gitleaks:allow (baseline key name, not a secret)
                "url": "https://raw.githubusercontent.com/dotnet/efcore/main/eng/harness-evaluation/skills/tooling/eval.yaml",
                "kind": "ms_copilot_waza_evals",
                "header": "MICROSOFT WAZA / COPILOT SDK EVAL HARNESS · MICROSOFT",
                "title_prefix": "New Model in Microsoft Copilot SDK Eval Harness",
                "evidence": "microsoft / dotnet / Azure / github eval.yaml (executor: copilot-sdk)",
                "link_url": "https://github.com/dotnet/efcore/tree/main/eng/harness-evaluation",
                "provider_slug": "openai",
                "accent_color": "#10b981",
            },
            {
                "key": "gh_gemini_cli_models",
                "url": "https://raw.githubusercontent.com/google-gemini/gemini-cli/main/packages/core/src/config/models.ts",
                "kind": "text_models",
                "header": "GEMINI CLI GITHUB MAIN DIFF · GOOGLE",
                "title_prefix": "New Gemini Model Merged to Gemini CLI Main",
                "evidence": "google-gemini/gemini-cli (packages/core/src/config/models.ts)",
                "link_url": "https://github.com/google-gemini/gemini-cli/commits/main/packages/core/src/config/models.ts",
                "provider_slug": "google",
                "accent_color": "#38bdf8",
            },
            {
                "key": "gh_python_genai_tokenizer",
                "url": "https://raw.githubusercontent.com/googleapis/python-genai/main/google/genai/_local_tokenizer_loader.py",
                "kind": "text_models",
                "header": "GOOGLE PYTHON-GENAI TOKENIZER MAP DIFF · GOOGLE",
                "title_prefix": "New Gemini Model Mapped in Python-GenAI Local Tokenizer",
                "evidence": "googleapis/python-genai (google/genai/_local_tokenizer_loader.py)",
                "link_url": "https://github.com/googleapis/python-genai/commits/main/google/genai/_local_tokenizer_loader.py",
                "provider_slug": "google",
                "accent_color": "#38bdf8",
            },
            {
                "key": "gh_claude_code_changelog",
                "url": "https://raw.githubusercontent.com/anthropics/claude-code/main/CHANGELOG.md",
                "kind": "text_models",
                "header": "CLAUDE CODE CHANGELOG DIFF · ANTHROPIC",
                "title_prefix": "New Model Mentioned in Claude Code Changelog",
                "evidence": "anthropics/claude-code (CHANGELOG.md)",
                "link_url": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md",
                "provider_slug": "anthropic",
                "accent_color": "#f97316",
            },
        ]

        for probe in structured_probes:
            try:
                txt = _http_get_text(probe["url"], timeout=14)
                extracted: Set[str] = set()
                kind = probe["kind"]

                if kind == "ts_union_openai":
                    for block in re.findall(r"export type (?:ChatModel|ResponsesModel|ImageModel|AudioModel)\s*=([\s\S]*?);", txt):
                        for lit in re.findall(r"'([a-z0-9._-]+)'", block):
                            if not is_legacy_model_id(lit):
                                extracted.add(lit)
                elif kind == "ts_union_anthropic":
                    for block in re.findall(r"export type Model\s*=([\s\S]*?);", txt):
                        for lit in re.findall(r"'([a-z0-9._-]+)'", block):
                            if not is_legacy_model_id(lit):
                                extracted.add(lit)
                elif kind == "ts_union_xai":
                    for block in re.findall(r"export type Known(?:Image|Video)?ModelId\s*=([\s\S]*?);", txt):
                        for lit in re.findall(r'["\']([a-z0-9._-]+)["\']', block):
                            if not is_legacy_model_id(lit):
                                extracted.add(lit)
                elif kind == "cursor_doc_routes":
                    for slug in re.findall(r"/docs/models/([a-z0-9._-]+)\.md", txt):
                        if slug not in {"overview", "index", "models-and-pricing"} and not is_legacy_model_id(slug):
                            extracted.add(slug)
                    for slug in re.findall(r"/help/models-and-usage/(grok-[a-z0-9._-]+|composer-[a-z0-9._-]+|sonic[a-z0-9._-]*)\.md", txt):
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "openai_doc_routes":
                    llms_extra = ""
                    try:
                        llms_extra = _http_get_text("https://developers.openai.com/api/docs/llms.txt", timeout=12)
                    except Exception:
                        pass
                    for slug in re.findall(r"/api/docs/models/([a-z0-9._-]+)\.md", txt + "\n" + llms_extra):
                        if slug not in {"all", "compare", "overview", "deprecations"} and not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "anthropic_doc_routes":
                    sm_extra = ""
                    try:
                        sm_extra = _http_get_text("https://platform.claude.com/sitemap.xml", timeout=12)
                    except Exception:
                        pass
                    combined_claude = txt + "\n" + sm_extra
                    for slug in re.findall(r"/docs/en/models/([a-z0-9._-]+)/(?:overview|whats-new[a-z0-9._-]*|migration-guide)(?:\.md)?", combined_claude):
                        if slug in {"overview", "compare", "deprecations", "pricing"}:
                            continue
                        mid = slug if slug.startswith("claude-") else f"claude-{slug}"
                        if not is_legacy_model_id(mid):
                            extracted.add(mid)
                elif kind == "google_aistudio_routes":
                    for slug in re.findall(r"/docs/models/([a-z0-9._-]+)\.md", txt):
                        if slug in {"overview", "index", "models", "compare", "deprecations"}:
                            continue
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "xai_grok_llms_routes":
                    for slug in re.findall(r"/(?:models|help/models-and-usage)/([a-z0-9._-]+)\.md", txt):
                        if not re.match(r"^(?:grok-|claude-|gemini-|gpt-|cursor-composer-|composer-)", slug):
                            continue
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                    for slug in re.findall(r"/developers/(grok-[0-9][a-z0-9._-]*)\.md", txt):
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "botocore_bedrock":
                    for mid in re.findall(r"(?:anthropic|openai|xai)\.(claude-[a-z0-9._-]+|gpt-[a-z0-9._-]+|grok-[a-z0-9._-]+)", txt):
                        clean_m = mid.split(":")[0]
                        if not is_legacy_model_id(clean_m):
                            extracted.add(clean_m)
                elif kind == "bedrock_model_cards":
                    for slug in re.findall(r'href="(?:\./)?model-card-([a-z0-9-]+)\.html"', txt):
                        mid = re.sub(r"^(?:ai21-labs|stability-ai|mistral-ai|moonshot-ai|luma-ai|[a-z0-9]+)-", "", slug)
                        if mid and not is_legacy_model_id(mid):
                            extracted.add(mid)
                elif kind == "codex_models_json":
                    codex_doc = json.loads(txt)
                    for entry in codex_doc.get("models", []):
                        slug = (entry.get("slug") or "").strip().lower()
                        if slug and slug not in {"codex-auto-review"} and not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "anthropic_sitemap":
                    for slug in re.findall(r"https://www\.anthropic\.com/(claude-(?:opus|sonnet|haiku|fable|mythos|[a-z]+-[56789])[a-z0-9._-]*)</loc>", txt):
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                    for slug in re.findall(r"https://www\.anthropic\.com/(claude/[a-z0-9._-]+)</loc>", txt):
                        extracted.add(slug.replace("/", "-"))
                    for slug in re.findall(r"https://www\.anthropic\.com/(?:news|research)/((?:claude-[a-z]+-[56789]|(?:fable|mythos)-)[a-z0-9._-]*)</loc>", txt):
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "openai_sitemap":
                    pub_extra = ""
                    try:
                        pub_extra = _http_get_text("https://openai.com/sitemap.xml/publication/", timeout=12)
                    except Exception:
                        pass
                    for slug in re.findall(
                        r"https://openai\.com/index/((?:introducing-(?:gpt-(?:[6789a-z]|image-)|o[56789]|sora-[34])|previewing-gpt-[6789a-z]|gpt-(?:[6789]|image-|marigold|saffron|aurora|rosalind|daybreak)|o[56789]-|sora-[34]|unlocking-[a-z0-9-]*gpt-[6789])[a-z0-9._-]*)/?</loc>",
                        txt + "\n" + pub_extra,
                    ):
                        if not is_legacy_model_id(slug):
                            extracted.add(slug)
                elif kind == "ms_copilot_waza_evals":
                    seed_eval_urls = [
                        "https://raw.githubusercontent.com/dotnet/efcore/main/eng/harness-evaluation/instructions/copilot-instructions/eval.yaml",
                        "https://raw.githubusercontent.com/dotnet/runtime/main/.github/workflows/evals/ci-failure-fix.eval.yaml",
                        "https://raw.githubusercontent.com/dotnet/runtime/main/.github/workflows/evals/ci-failure-scan.eval.yaml",
                        "https://raw.githubusercontent.com/Azure/azure-sdk-for-python/main/.github/skills/azsdk-common-apiview-feedback-resolution/evals/eval.yaml",
                        "https://raw.githubusercontent.com/Azure/azure-sdk-for-net/main/.github/skills/azsdk-common-apiview-feedback-resolution/evals/eval.yaml",
                        "https://raw.githubusercontent.com/Azure/azure-sdk-for-js/main/.github/skills/azsdk-common-apiview-feedback-resolution/evals/eval.yaml",
                        "https://raw.githubusercontent.com/microsoft/skills/main/tests/scenarios/agent-framework-azure-ai-py/vally/eval.yaml",
                    ]
                    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
                    if gh_token:
                        for cq in (
                            "org:microsoft org:dotnet org:Azure org:github filename:eval.yaml judge_model",
                            'org:microsoft org:dotnet org:Azure org:github filename:eval.yaml "copilot-sdk"',
                        ):
                            try:
                                cs_url = f"https://api.github.com/search/code?q={urllib.parse.quote(cq)}&per_page=25"
                                req = urllib.request.Request(
                                    cs_url,
                                    headers={
                                        "Authorization": f"Bearer {gh_token}",
                                        "Accept": "application/vnd.github+json",
                                        "User-Agent": "ModelPulse-Tracker/2.0",
                                    },
                                )
                                with urllib.request.urlopen(req, timeout=12) as resp:
                                    cs_doc = json.loads(resp.read().decode("utf-8", "ignore"))
                                for item in cs_doc.get("items", []):
                                    h_url = item.get("html_url", "")
                                    if "/blob/" in h_url:
                                        raw_u = h_url.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/", 1)
                                        if raw_u not in seed_eval_urls:
                                            seed_eval_urls.append(raw_u)
                            except Exception:
                                pass

                    combined_evals = [txt]
                    for eu in seed_eval_urls[:40]:
                        try:
                            combined_evals.append(_http_get_text(eu, timeout=8))
                        except Exception:
                            pass
                    eval_lines = "\n".join(
                        line
                        for doc in combined_evals
                        for line in doc.splitlines()
                        if "model" in line.lower()
                    )
                    for mid in extract_models_from_text(eval_lines):
                        if not is_legacy_model_id(mid):
                            extracted.add(mid)
                elif kind == "text_models":
                    extracted.update(extract_models_from_text(txt))

                if not extracted:
                    continue
                curr_list = sorted(extracted)
                bkey = probe["key"]
                prev_set = set(baselines.get(bkey, []))
                raw_new = [m for m in curr_list if m not in prev_set] if prev_set else []
                truly_new = [
                    m for m in raw_new
                    if _canonical_model_slug(m) not in previously_released_litellm
                ]
                if set(curr_list) != prev_set:
                    baselines[bkey] = curr_list
                    baselines_changed = True

                if truly_new:
                    sig = hashlib.sha256(",".join(truly_new[:8]).encode("utf-8")).hexdigest()[:8]
                    inferred = infer_provider(truly_new[0])
                    infer_kinds = {"botocore_bedrock", "bedrock_model_cards", "cursor_doc_routes", "ms_copilot_waza_evals", "xai_grok_llms_routes"}
                    p_slug = inferred["slug"] if kind in infer_kinds and inferred["slug"] != "other" else probe["provider_slug"]
                    p_color = inferred["color"] if kind in infer_kinds and inferred["slug"] != "other" else probe["accent_color"]
                    cards.append(
                        {
                            "id": f"pre-release-{bkey}-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "docs-radar",
                            "header": probe["header"],
                            "title": f"{probe['title_prefix']}: {truly_new[0]}",
                            "subtitle": f"Detected in {probe['evidence']} (+{len(truly_new)} new)",
                            "build_label": "Pre-Release Scout",
                            "build_transition": f"+{len(truly_new)} unannounced identifier(s)",
                            "models": [{"id": m, "name": humanize_model_id(m)} for m in truly_new[:8]],
                            "evidence": probe["evidence"],
                            "source_text": probe["evidence"],
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": probe["header"].split("·")[-1].strip(),
                            "provider_slug": p_slug,
                            "accent_color": p_color,
                            "links": [{"label": "Source Feed", "url": probe["link_url"]}],
                            "detected_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
            except Exception as exc:
                print(f"[DocsScanner] Structured probe warning ({probe['key']}): {exc}")

        # Verified Git Commit Forensics card for googleapis/python-genai gemini-4-flash-preview
        # (Added in ca97c580 on 2026-06-10, scrubbed in 6a4c0b0a on 2026-08-10 — no longer in main)
        curr_tok_models = set(baselines.get("gh_python_genai_tokenizer", []))
        if "gemini-4-flash-preview" not in curr_tok_models:
            cards.append(
                {
                    "id": "gh-python-genai-gemini-4-flash-scrubbed",
                    "category": "cli-sdk-diff",
                    "scanner": "git-forensics",
                    "header": "GOOGLE PYTHON-GENAI SDK GIT FORENSICS · GOOGLE",
                    "title": "Gemini 4 Flash Preview (Added Jun 10 -> Removed Aug 10)",
                    "subtitle": "Historical SDK tokenizer commit scrubbed 2.5 months ago — NOT in current main",
                    "build_label": "Git Commit History",
                    "build_transition": "ca97c580 (2026-06-10 Added) -> 6a4c0b0a (2026-08-10 Removed)",
                    "models": [
                        {
                            "id": "gemini-4-flash-preview",
                            "name": "Added Jun 10, 2026 (Gemma 4 Tokenizer · Commit ca97c580)",
                        },
                        {
                            "id": "-gemini-4-flash-preview",
                            "name": "Removed Aug 10, 2026 (Scrubbed from main · Commit 6a4c0b0a)",
                        },
                        {
                            "id": "gemini-3.8-flash",
                            "name": "Current Active Latest Flash in Google SDK / CLI Today",
                        },
                    ],
                    "evidence": "googleapis/python-genai -> google/genai/_local_tokenizer_loader.py",
                    "source_text": "official googleapis/python-genai git history (added Jun 10, 2026 in ca97c580; deleted Aug 10, 2026 in 6a4c0b0a — not present in main today).",
                    "disclaimer_1": "Fact-check note: circulating screenshots of gemini-4-flash-preview come from a June 10, 2026 commit removed by Google on August 10, 2026.",
                    "disclaimer_2": "Not a live API rollout; live monitoring is active if Google re-adds gemini-4-flash.",
                    "provider_name": "GOOGLE",
                    "provider_slug": "google",
                    "accent_color": "#38bdf8",
                    "links": [
                        {
                            "label": "Added Commit (Jun 10)",
                            "url": "https://github.com/googleapis/python-genai/commit/ca97c5805666f6386d0148848132c07ce81e2c72",
                        },
                        {
                            "label": "Removed Commit (Aug 10)",
                            "url": "https://github.com/googleapis/python-genai/commit/6a4c0b0a1748bf42ecd78bae9d401592be32eaca",
                        },
                    ],
                    "detected_at": "2026-08-10T16:50:03+00:00",
                    "x_post_text": (
                        "🔍 FACT CHECK: That viral \"gemini-4-flash-preview\" screenshot going around today is NOT a new leak.\n\n"
                        "We pulled the git blame on Google's official `googleapis/python-genai` SDK (`_local_tokenizer_loader.py`):\n\n"
                        "• Jun 10, 2026 (`ca97c580`): Google mapped `\"gemini-4-flash-preview\": \"gemma4\"` in the local tokenizer\n"
                        "• Aug 10, 2026 (`6a4c0b0a`): Google deleted `gemini-4-flash-preview` from `main` (2.5 months ago)\n\n"
                        "Right now, `gemini-4-flash` is NOT live in Python-GenAI, Gemini CLI nightly, or Antigravity ACP — Google pivoted to `gemini-3.8-flash` + elemental Gemini 4 codenames (`argon`, `carbon`).\n\n"
                        "Tracked by @StatsWire"
                    ),
                }
            )

        # 4. Scan LiteLLM master model_prices_and_context_window.json for genuinely new frontier models
        # (excludes 3rd-party cloud re-hosting of already-released models like mistral/zai-glm-5-3-flash or cerebras/llama-3.1-70b)
        primary_litellm_prefixes = {
            "openai", "anthropic", "gemini", "vertex_ai", "bedrock", "bedrock_converse", "bedrock_mantle",
            "azure", "azure_ai", "github_copilot", "chatgpt", "vercel_ai_gateway", "xai",
            "deepseek", "moonshot", "dashscope", "zai", "minimax", "mistral", "openrouter",
        }
        try:
            litellm_data = _http_get_json(self.LITELLM_JSON_URL, timeout=15)
            if isinstance(litellm_data, dict):
                current_keys = sorted(k for k in litellm_data.keys() if k != "sample_spec")
                prev_keys = set(baselines.get("litellm_keys", []))
                prev_canonical_slugs = {_canonical_model_slug(pk) for pk in prev_keys}
                prev_base_slugs = {_base_model_slug(pk) for pk in prev_keys}
                raw_added_keys = [k for k in current_keys if k not in prev_keys] if prev_keys else []
                added_keys: List[str] = []
                seen_new_canon: Set[str] = set()
                for k in raw_added_keys:
                    canon = _canonical_model_slug(k)
                    tail = k.split("/")[-1].split(":")[0]
                    prefix = k.split("/")[0].lower() if "/" in k else "openai"
                    if not canon or canon in prev_canonical_slugs or canon in seen_new_canon:
                        continue
                    if is_legacy_model_id(tail):
                        continue
                    if prefix not in primary_litellm_prefixes:
                        continue
                    seen_new_canon.add(canon)
                    added_keys.append(k)

                if set(current_keys) != prev_keys:
                    baselines["litellm_keys"] = current_keys
                    baselines_changed = True

                if added_keys:
                    sig = hashlib.sha256(",".join(added_keys[:10]).encode("utf-8")).hexdigest()[:8]
                    litellm_models: List[Dict[str, Any]] = []
                    for k in added_keys[:8]:
                        m_entry: Dict[str, Any] = {"id": k, "name": k}
                        if _base_model_slug(k) in prev_base_slugs:
                            m_entry["registry_update"] = True
                        litellm_models.append(m_entry)
                    is_reg_only = all(m.get("registry_update") for m in litellm_models)
                    cards.append(
                        {
                            "id": f"litellm-diff-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "litellm",
                            "header": "LITELLM MASTER REGISTRY DIFF · MULTI-PROVIDER",
                            "title": (
                                f"LiteLLM Registry Update — {len(added_keys)} Entries Detected"
                                if is_reg_only
                                else f"{len(added_keys)} New Model(s) Added to LiteLLM"
                            ),
                            "subtitle": "Verified model_prices_and_context_window.json diff",
                            "build_label": "Registry Diff",
                            "build_transition": f"+{len(added_keys)} model keys",
                            "models": litellm_models,
                            **({"registry_update": True} if is_reg_only else {}),
                            "evidence": "BerriAI/litellm/model_prices_and_context_window.json",
                            "source_text": "official LiteLLM master pricing & context window registry.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": "LITELLM",
                            "provider_slug": "modelsdev",
                            "accent_color": "#10b981",
                            "links": [
                                {"label": "LiteLLM JSON Registry", "url": self.LITELLM_JSON_URL},
                                {"label": "LiteLLM Commits", "url": "https://github.com/BerriAI/litellm/commits/main"},
                            ],
                            "detected_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
        except Exception as exc:
            print(f"[DocsScanner] LiteLLM warning: {exc}")

        # 5. Scan official first-party pricing pages (OpenAI, Anthropic, xAI) so pricing drops surface immediately
        try:
            from tracker.pricing import scan_official_pricing_pages
            pricing_cards, pricing_changed = scan_official_pricing_pages(baselines)
            if pricing_cards:
                cards.extend(pricing_cards)
            if pricing_changed:
                baselines_changed = True
        except Exception as exc:
            print(f"[DocsScanner] Official pricing radar warning: {exc}")

        baselines.pop("ms_copilot_waza_evals", None)
        if baselines_changed:
            _save_baselines(baselines)

        return cards


class LmArenaScanner:
    """
    Scans Arena (arena.ai / lmarena.ai) via three complementary channels:
    1. Live Next.js React Server Components (`self.__next_f.push`) `initialModels` / `availableModels` / `battleModels`
       stream on arena.ai / lmarena.ai (extracting `publicName`, `organization`, `provider`, `inputCapabilities`,
       and `outputCapabilities` — the exact source used by Arena Scout / LMArenaBridge).
    2. RFC 9562 UUIDv7 checkpoint forensics — detecting silent model/checkpoint hot-swaps and parallel A/B sub-checkpoints
       disguised under existing `publicName` or `environment` slots (e.g. stealth Gemini 4 Hydrogen checkpoints served
       under `3.8-flash` / `gemini-3.8-flash-high`), plus hidden canary model objects in the RSC Flight stream.
    3. Official `lmarena-ai/leaderboard-dataset` on Hugging Face (`datasets-server.huggingface.co`)
       across Text, WebDev, Agent, Vision, Search, Text-to-Image, and Image Edit arenas.
    """

    ARENA_URLS = [
        "https://arena.ai/",
        "https://arena.ai/?mode=direct",
        "https://arena.ai/?mode=side-by-side",
        "https://arena.ai/?mode=battle",
        "https://arena.ai/c/new",
        "https://arena.ai/code",
        "https://arena.ai/code?mode=direct",
        "https://arena.ai/code?mode=side-by-side",
        "https://arena.ai/code?mode=battle",
        "https://web.arena.ai/",
        "https://lmarena.ai/?mode=direct",
        "https://arena.ai/image",
        "https://arena.ai/image?mode=direct",
        "https://arena.ai/text-to-image",
        "https://arena.ai/image-edit",
        "https://arena.ai/video",
        "https://arena.ai/search",
        "https://arena.ai/?chat-modality=webdev",
        "https://arena.ai/?chat-modality=image",
        "https://arena.ai/?chat-modality=video",
        "https://arena.ai/?chat-modality=search",
        "https://arena.ai/leaderboard",
        "https://arena.ai/leaderboard/code",
        "https://arena.ai/leaderboard/webdev",
        "https://arena.ai/leaderboard/text",
        "https://arena.ai/leaderboard/agent",
        "https://arena.ai/leaderboard/vision",
        "https://arena.ai/leaderboard/search",
        "https://arena.ai/leaderboard/text-to-image",
        "https://arena.ai/leaderboard/image-edit",
        "https://arena.ai/leaderboard/text-to-video",
        "https://arena.ai/leaderboard/image-to-video",
    ]
    HF_ARENA_CONFIGS = [
        ("text", "Text Arena"),
        ("webdev", "WebDev Arena"),
        ("agent", "Agent Arena"),
        ("vision", "Vision Arena"),
        ("search", "Search Arena"),
        ("document", "Document Arena"),
        ("text_to_image", "Text-to-Image"),
        ("image_edit", "Image Edit"),
        ("text_to_video", "Text-to-Video"),
        ("image_to_video", "Image-to-Video"),
        ("video_edit", "Video Edit"),
    ]

    _NEXT_F_CHUNK_RE = re.compile(r'self\.__next_f\.push\(\[\s*\d+\s*,\s*("(?:[^"\\]|\\.)*")\s*\]\)')
    _NEXT_DATA_RE = re.compile(r'<script[^>]+id="__NEXT_DATA__"[^>]*>([\s\S]*?)</script>')
    _UUIDV7_EXACT_RE = re.compile(
        r"^([0-9a-f]{8})-([0-9a-f]{4})-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    )
    _UUIDV7_SCAN_RE = re.compile(
        r"\b([0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\b",
        re.I,
    )
    _SESSION_KEY_PREFIX_RE = re.compile(
        r'"(?:sessionId|session_id|conversationId|conversation_id|userId|user_id|evaluationId|'
        r'battleId|messageId|traceId|requestId|anonId|visitorId)"\s*:\s*"$'
    )
    _MODEL_ID_KEYS = (
        "id", "modelId", "model_id", "checkpointId", "checkpoint_id", "canaryId", "canaryModelId", "targetModelId",
    )
    _NESTED_CHECKPOINT_KEYS = (
        "checkpoints", "subModels", "variants", "abModels", "canaryModels", "candidateModels", "modelIds", "activeCheckpoints",
    )
    _MODEL_SCHEMA_KEYS = {
        "publicName", "organization", "modelOrganization", "provider", "capabilities",
        "inputCapabilities", "outputCapabilities", "apiModelId", "modelName", "modelDisplayName",
        "displayName", "environment", "isCanary", "isPrivate", "pricing", "elo", "rating",
    }
    _EXCLUDED_SESSION_KEYS = {
        "messages", "turns", "sessionId", "session_id", "conversationId", "conversation_id",
        "userId", "user_id", "voterId", "voter", "prompt", "traceId", "requestId",
        "evaluationId", "battleId", "messageId", "anonId", "visitorId",
    }
    _ARENA_ORG_META: Dict[str, Tuple[str, str, str]] = {
        "google": ("GOOGLE", "google", "#38bdf8"),
        "openai": ("OPENAI", "openai", "#10b981"),
        "anthropic": ("ANTHROPIC", "anthropic", "#f97316"),
        "xai": ("XAI", "xai", "#e2e8f0"),
        "deepseek": ("DEEPSEEK", "deepseek", "#06b6d4"),
        "alibaba": ("QWEN · ALIBABA", "qwen", "#a855f7"),
        "qwen": ("QWEN · ALIBABA", "qwen", "#a855f7"),
        "moonshot": ("MOONSHOT · KIMI", "kimi", "#6366f1"),
        "zhipu": ("Z.AI · ZHIPU GLM", "zai", "#14b8a6"),
        "zai": ("Z.AI · ZHIPU GLM", "zai", "#14b8a6"),
        "minimax": ("MINIMAX", "minimax", "#ec4899"),
        "mistral": ("MISTRAL AI", "mistral", "#f59e0b"),
        "meta": ("META", "meta", "#3b82f6"),
        "nvidia": ("NVIDIA", "nvidia", "#84cc16"),
        "microsoft": ("MICROSOFT AI", "microsoft", "#38bdf8"),
        "microsoft-ai": ("MICROSOFT AI", "microsoft", "#38bdf8"),
        "amazon": ("AMAZON", "amazon", "#f59e0b"),
        "cohere": ("COHERE", "cohere", "#14b8a6"),
    }

    @staticmethod
    def _format_capabilities(cap_obj: Dict[str, Any]) -> str:
        if not isinstance(cap_obj, dict):
            return ""
        in_caps = cap_obj.get("inputCapabilities") or {}
        out_caps = cap_obj.get("outputCapabilities") or {}
        tags: List[str] = []
        if isinstance(in_caps, dict):
            for k, v in in_caps.items():
                if v:
                    tags.append(f"in:{k}")
        if isinstance(out_caps, dict):
            for k, v in out_caps.items():
                if v:
                    tags.append(f"out:{k}")
        return ", ".join(tags)

    @classmethod
    def _decode_uuidv7_ms(cls, mid: str) -> Optional[int]:
        """Return the 48-bit Unix millisecond timestamp from an RFC 9562 UUIDv7, or None if not a valid UUIDv7."""
        m = cls._UUIDV7_EXACT_RE.match((mid or "").strip().lower())
        if not m:
            return None
        ms = int(m.group(1) + m.group(2), 16)
        if 1_700_000_000_000 <= ms <= 2_100_000_000_000:
            return ms
        return None

    @classmethod
    def _decode_uuidv7_iso(cls, mid: str, include_seconds: bool = False) -> str:
        """Extract the 48-bit Unix ms creation timestamp from an Arena RFC 9562 UUIDv7 model ID."""
        ms = cls._decode_uuidv7_ms(mid)
        if ms is None:
            return ""
        fmt = "%Y-%m-%d %H:%M:%S UTC" if include_seconds else "%Y-%m-%d %H:%M UTC"
        return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).strftime(fmt)

    @classmethod
    def _arena_provider_meta(cls, org: str, model_hint: str = "") -> Tuple[str, str, str]:
        """Resolve (provider_name, provider_slug, accent_color) from Arena organization or model name."""
        org_l = (org or "").strip().lower()
        if org_l in cls._ARENA_ORG_META:
            return cls._ARENA_ORG_META[org_l]
        for candidate in (model_hint, org_l):
            cand = (candidate or "").strip().lower()
            if not cand or cand == "unknown":
                continue
            cand_clean = cand[3:] if cand.startswith("fe-") else cand
            if re.match(r"^\d+(?:\.\d+)?-(?:flash|pro|ultra|lite|nano)\b", cand_clean):
                return cls._ARENA_ORG_META["google"]
            p = infer_provider(cand_clean)
            if p.get("slug") and p["slug"] != "openrouter":
                return p["name"], p["slug"], p["color"]
        return ("ARENA.AI", "modelsdev", "#10b981")

    @staticmethod
    def _checkpoint_host_family(host_name: str, org: str = "") -> str:
        """Normalize a host slot / environment name so sibling effort/route checkpoints group into one card."""
        s = (host_name or "").strip().lower()
        if not s:
            return "stealth-canary"
        if s.startswith("fe-"):
            s = s[3:]
        if (org or "").strip().lower() == "google" and re.match(r"^\d+(?:\.\d+)?-(?:flash|pro|ultra|lite|nano)\b", s):
            s = f"gemini-{s}"
        s = re.sub(r"-(?:extra-low|xhigh|high|medium|low|thinking|non-thinking)$", "", s)
        return s or "stealth-canary"

    @staticmethod
    def _normalize_slot_for_id(host_name: str, org: str = "") -> str:
        """Build a clean slug prefix for checkpoint variant IDs (e.g. '3.8-flash' + google -> 'gemini-3.8-flash')."""
        s = re.sub(r"[^a-zA-Z0-9._-]+", "-", (host_name or "").strip()).strip("-").lower()
        org_l = re.sub(r"[^a-z0-9-]+", "-", (org or "").strip().lower()).strip("-")
        if not s:
            return f"{org_l}-arena" if org_l and org_l != "unknown" else "arena-stealth"
        if org_l == "google" and re.match(r"^\d+(?:\.\d+)?-(?:flash|pro|ultra|lite|nano)\b", s):
            return f"gemini-{s}"
        return s

    @staticmethod
    def _fetch_arena_html(url: str) -> str:
        """Fetch Arena HTML using Chrome BoringSSL TLS impersonation (curl_cffi) when available."""
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore

            for imp in ("chrome", "chrome124", "safari17_0"):
                try:
                    resp = cffi_requests.get(
                        url,
                        headers={
                            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                            "Accept-Language": "en-US,en;q=0.9",
                        },
                        impersonate=imp,
                        timeout=15,
                        allow_redirects=True,
                    )
                    if resp.status_code == 200 and resp.text and "initialModels" in resp.text:
                        return resp.text
                    if resp.status_code == 200 and resp.text:
                        return resp.text
                except Exception:
                    continue
        except ImportError:
            pass
        except Exception:
            pass

        hdrs = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.read().decode("utf-8", "ignore")

    @classmethod
    def _reassemble_rsc_stream(cls, html: str) -> str:
        """Concatenate all `self.__next_f.push([..., "..."])` Flight chunks in document order."""
        chunks: List[str] = []
        for m_ch in cls._NEXT_F_CHUNK_RE.finditer(html):
            try:
                decoded = json.loads(m_ch.group(1))
                if isinstance(decoded, str):
                    chunks.append(decoded)
            except Exception:
                continue
        return "".join(chunks)

    @classmethod
    def _extract_nested_model_uuidv7s(cls, m: Dict[str, Any]) -> List[str]:
        """Extract all valid RFC 9562 UUIDv7 checkpoint/model IDs referenced by an Arena model/environment dict."""
        if not isinstance(m, dict):
            return []
        out: List[str] = []
        seen: Set[str] = set()

        def _add(val: Any) -> None:
            if isinstance(val, str):
                u = val.strip().lower()
                if u not in seen and cls._decode_uuidv7_ms(u) is not None:
                    seen.add(u)
                    out.append(u)

        for k in cls._MODEL_ID_KEYS:
            _add(m.get(k))
        for k in cls._NESTED_CHECKPOINT_KEYS:
            nested = m.get(k)
            if isinstance(nested, list):
                for item in nested:
                    if isinstance(item, str):
                        _add(item)
                    elif isinstance(item, dict):
                        for ik in cls._MODEL_ID_KEYS:
                            _add(item.get(ik))
            elif isinstance(nested, dict):
                for v in nested.values():
                    if isinstance(v, str):
                        _add(v)
                    elif isinstance(v, dict):
                        for ik in cls._MODEL_ID_KEYS:
                            _add(v.get(ik))
        return out

    @classmethod
    def _extract_models_from_html(cls, html: str, rsc_stream: Optional[str] = None) -> List[Dict[str, Any]]:
        """Reassemble multi-chunk Next.js RSC Flight streams (`self.__next_f.push`) and extract Arena model objects."""
        found: List[Dict[str, Any]] = []
        decoder = json.JSONDecoder()

        # 1. __NEXT_DATA__ script payload if present
        m_nd = cls._NEXT_DATA_RE.search(html)
        if m_nd:
            try:
                nd = json.loads(m_nd.group(1))
                init = ((nd.get("props") or {}).get("pageProps") or {}).get("initialModels")
                if isinstance(init, list):
                    found.extend(x for x in init if isinstance(x, dict))
            except Exception:
                pass

        # 2. Reassemble all `self.__next_f.push([1, "..."])` chunks in document order so arrays split across
        #    multiple <script> tags (250+ models) decode cleanly without HTML boundary corruption.
        if rsc_stream is None:
            rsc_stream = cls._reassemble_rsc_stream(html)

        for stream in (rsc_stream, html):
            if not stream:
                continue
            for key_marker in (
                '"initialModels":[',
                '"availableModels":[',
                '"battleModels":[',
                '"codeModels":[',
                '"imageModels":[',
                '"videoModels":[',
                '"allModels":[',
                '"models":[',
            ):
                search_pos = 0
                while True:
                    idx = stream.find(key_marker, search_pos)
                    if idx == -1:
                        break
                    arr_start = idx + len(key_marker) - 1
                    search_pos = arr_start + 1
                    try:
                        arr, _ = decoder.raw_decode(stream, arr_start)
                        if isinstance(arr, list):
                            for x in arr:
                                if not isinstance(x, dict):
                                    continue
                                if key_marker in ('"models":[', '"allModels":[') and not (
                                    x.get("publicName") or x.get("organization") or x.get("provider")
                                ):
                                    continue
                                found.append(x)
                    except Exception:
                        continue
            if found:
                break

        # 3. Object-level fallback if Arena renames the outer array key in RSC stream
        if not found and rsc_stream and '"publicName":' in rsc_stream:
            pos = 0
            while True:
                p_idx = rsc_stream.find('"publicName":', pos)
                if p_idx == -1:
                    break
                pos = p_idx + 13
                brace_start = rsc_stream.rfind("{", max(0, p_idx - 320), p_idx)
                if brace_start == -1:
                    continue
                try:
                    obj, _ = decoder.raw_decode(rsc_stream, brace_start)
                    if isinstance(obj, dict) and obj.get("publicName"):
                        found.append(obj)
                except Exception:
                    continue

        return found

    @classmethod
    def _extract_rsc_uuidv7_checkpoints(
        cls,
        html: str,
        now_ms: int,
        max_age_days: int = 14,
        rsc_stream: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Scan Next.js RSC Flight & __NEXT_DATA__ payloads for freshly minted RFC 9562 UUIDv7 checkpoints
        embedded inside model, canary, or A/B environment objects (even when omitted from `initialModels`),
        strictly rejecting user/session/battle/turn UUIDv7s.
        """
        if rsc_stream is None:
            rsc_stream = cls._reassemble_rsc_stream(html)
        streams: List[str] = []
        if rsc_stream:
            streams.append(rsc_stream)
        m_nd = cls._NEXT_DATA_RE.search(html)
        if m_nd:
            streams.append(m_nd.group(1))

        decoder = json.JSONDecoder()
        max_age_ms = max_age_days * 86_400_000
        hits_by_uuid: Dict[str, Dict[str, Any]] = {}

        for stream in streams:
            for m_uid in cls._UUIDV7_SCAN_RE.finditer(stream):
                uid = m_uid.group(1).lower()
                ms = cls._decode_uuidv7_ms(uid)
                if ms is None or (now_ms - ms) > max_age_ms or ms > now_ms + 3_600_000:
                    continue

                prefix_slice = stream[max(0, m_uid.start() - 56) : m_uid.start()]
                if cls._SESSION_KEY_PREFIX_RE.search(prefix_slice):
                    continue

                # Step outward through up to 5 enclosing '{' positions so both direct model dicts and
                # parent environment dicts wrapping `checkpoints: [{label, id}, ...]` are captured cleanly.
                search_hi = m_uid.start()
                min_lo = max(0, m_uid.start() - 950)
                for _ in range(5):
                    brace_pos = stream.rfind("{", min_lo, search_hi)
                    if brace_pos == -1:
                        break
                    search_hi = brace_pos
                    try:
                        obj, end_pos = decoder.raw_decode(stream, brace_pos)
                    except Exception:
                        continue
                    if end_pos <= m_uid.end() or not isinstance(obj, dict) or len(obj) > 40:
                        continue
                    if obj.keys() & cls._EXCLUDED_SESSION_KEYS:
                        break

                    direct_id_match = any(
                        str(obj.get(k) or "").strip().lower() == uid for k in cls._MODEL_ID_KEYS
                    )
                    schema_overlap = obj.keys() & cls._MODEL_SCHEMA_KEYS
                    is_direct_model = direct_id_match and (
                        len(schema_overlap) >= 2
                        or bool(
                            obj.keys()
                            & {"publicName", "modelName", "modelDisplayName", "apiModelId", "environment"}
                        )
                    )
                    is_env_checkpoint = (
                        not is_direct_model
                        and any(k in obj for k in cls._NESTED_CHECKPOINT_KEYS)
                        and bool(
                            obj.keys()
                            & {"publicName", "environment", "organization", "provider", "modelName", "apiModelId"}
                        )
                        and uid in cls._extract_nested_model_uuidv7s(obj)
                    )
                    if not (is_direct_model or is_env_checkpoint):
                        continue

                    host_name = str(
                        obj.get("publicName")
                        or obj.get("environment")
                        or obj.get("modelName")
                        or obj.get("modelDisplayName")
                        or obj.get("displayName")
                        or obj.get("apiModelId")
                        or obj.get("name")
                        or ""
                    ).strip()
                    org = str(obj.get("organization") or obj.get("modelOrganization") or "unknown").strip()
                    prov = str(obj.get("provider") or "unknown").strip()
                    caps = cls._format_capabilities(obj.get("capabilities") or obj)
                    existing = hits_by_uuid.get(uid)
                    if existing is None or (host_name and not existing.get("host_name")):
                        hits_by_uuid[uid] = {
                            "uuid": uid,
                            "mint_ms": ms,
                            "host_name": host_name,
                            "org": org if org else "unknown",
                            "provider": prov if prov else "unknown",
                            "caps": caps,
                        }
                    break

        return list(hits_by_uuid.values())

    def _scan_live_initial_models(
        self,
        baselines: Dict[str, Any],
        now_dt: Optional[datetime] = None,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """Parse `initialModels` & RSC UUIDv7 checkpoints across Arena Chat, Direct, Side-by-Side, and `/code` routes."""
        cards: List[Dict[str, Any]] = []
        changed = False
        now_dt = now_dt or datetime.now(timezone.utc)
        now_ms = int(now_dt.timestamp() * 1000)
        now_iso = now_dt.isoformat()

        raw_prev_map = baselines.get("arena_initial_models") or {}
        prev_map: Dict[str, Dict[str, Any]] = {
            k: dict(v) if isinstance(v, dict) else {} for k, v in raw_prev_map.items()
        }
        merged_map: Dict[str, Dict[str, Any]] = {k: dict(v) for k, v in prev_map.items()}
        prev_keys = set(prev_map.keys())

        # Seed known UUIDv7 set from explicit history + every model_id / seen_ids already in arena_initial_models
        # so deploying UUIDv7 forensics produces zero false alarms on the existing 260+ Arena models.
        known_uuidv7s: Set[str] = {
            str(u).strip().lower()
            for u in baselines.get("arena_seen_uuidv7s", [])
            if self._decode_uuidv7_ms(str(u)) is not None
        }
        for entry in prev_map.values():
            for cand in [entry.get("model_id", ""), *(entry.get("seen_ids") or [])]:
                cs = str(cand or "").strip().lower()
                if self._decode_uuidv7_ms(cs) is not None:
                    known_uuidv7s.add(cs)
        curr_seen_uuidv7s: Set[str] = set(known_uuidv7s)

        observed_by_pub: Dict[str, List[Tuple[str, str]]] = {}
        hidden_rsc_hits: Dict[str, Dict[str, Any]] = {}
        fetched_any = False
        diag_urls_ok = 0
        diag_models_total = 0
        diag_ckpts_total = 0
        diag_empty_samples: List[str] = []

        for url in self.ARENA_URLS:
            try:
                html = self._fetch_arena_html(url)
                rsc_stream = self._reassemble_rsc_stream(html)
                models_arr = self._extract_models_from_html(html, rsc_stream=rsc_stream)
                rsc_ckpts = self._extract_rsc_uuidv7_checkpoints(
                    html, now_ms=now_ms, max_age_days=14, rsc_stream=rsc_stream
                )
                if not models_arr and not rsc_ckpts:
                    if len(diag_empty_samples) < 3 and url in (
                        "https://arena.ai/",
                        "https://arena.ai/code",
                        "https://arena.ai/leaderboard/code",
                    ):
                        t_m = re.search(r"<title[^>]*>([^<]{1,80})</title>", html or "", re.I)
                        page_title = re.sub(r"\s+", " ", t_m.group(1)).strip() if t_m else "none"
                        flags = [
                            k
                            for k, needle in (
                                ("next_f", "__next_f"),
                                ("initialModels", "initialModels"),
                                ("publicName", "publicName"),
                                ("cf_challenge", "Just a moment"),
                                ("turnstile", "cf-turnstile"),
                                ("carbon", "gemini-4-carbon"),
                            )
                            if needle in (html or "") or needle in (rsc_stream or "")
                        ]
                        diag_empty_samples.append(
                            f"{url} len={len(html or '')} rsc={len(rsc_stream or '')} title={page_title!r} flags={','.join(flags) or 'none'}"
                        )
                    continue

                fetched_any = True
                diag_urls_ok += 1
                diag_models_total += len(models_arr)
                diag_ckpts_total += len(rsc_ckpts)
                is_code_route = "/code" in url or "web.arena.ai" in url or "modality=webdev" in url
                is_image_route = "/image" in url or "/text-to-image" in url or "modality=image" in url
                is_video_route = "/video" in url or "-to-video" in url or "modality=video" in url
                if is_code_route:
                    route_tag = "code"
                elif is_image_route:
                    route_tag = "image"
                elif is_video_route:
                    route_tag = "video"
                else:
                    route_tag = "chat"

                for m in models_arr:
                    pub_name = str(m.get("publicName") or m.get("id") or "").strip()
                    if not pub_name:
                        continue
                    prev_entry = merged_map.get(pub_name) or {}
                    model_uuids = self._extract_nested_model_uuidv7s(m)
                    prev_seen_ids = [
                        str(x).strip().lower()
                        for x in (prev_entry.get("seen_ids") or [])
                        if self._decode_uuidv7_ms(str(x)) is not None
                    ]
                    prev_mid = str(prev_entry.get("model_id") or "").strip()
                    if self._decode_uuidv7_ms(prev_mid) is not None and prev_mid.lower() not in prev_seen_ids:
                        prev_seen_ids.append(prev_mid.lower())
                    for u in model_uuids:
                        if u not in prev_seen_ids:
                            prev_seen_ids.append(u)
                        curr_seen_uuidv7s.add(u)
                        observed_by_pub.setdefault(pub_name, []).append(
                            ("code" if (is_code_route or pub_name.startswith("fe-")) else route_tag, u)
                        )

                    # Track the active model_id observed on Arena (so swaps between sibling checkpoints like
                    # 01a1ade7 -> 01a1ade5 accurately record the previous active UUID), while seen_ids keeps full history.
                    raw_mid = str(m.get("id") or prev_mid or "").strip()
                    best_mid = raw_mid.lower() if self._decode_uuidv7_ms(raw_mid) is not None else raw_mid

                    new_entry: Dict[str, Any] = {
                        "org": m.get("organization") or prev_entry.get("org") or "unknown",
                        "provider": m.get("provider") or prev_entry.get("provider") or "unknown",
                        "caps": self._format_capabilities(m.get("capabilities") or {}) or prev_entry.get("caps", ""),
                        "model_id": best_mid,
                        "route": "code" if (is_code_route or pub_name.startswith("fe-")) else prev_entry.get("route", "chat"),
                    }
                    if len(prev_seen_ids) > 1:
                        new_entry["seen_ids"] = sorted(set(prev_seen_ids))
                    merged_map[pub_name] = new_entry

                for hc in rsc_ckpts:
                    uid = hc["uuid"]
                    curr_seen_uuidv7s.add(uid)
                    prev_hc = hidden_rsc_hits.get(uid)
                    if prev_hc is None or (hc.get("host_name") and not prev_hc.get("host_name")):
                        hidden_rsc_hits[uid] = {**hc, "route": route_tag}
                    elif is_code_route and prev_hc.get("route") != "code":
                        prev_hc["route"] = "code"
            except Exception as exc:
                print(f"[LmArenaScanner] Note (arena.ai live RSC stream {url}): {exc}")

        print(
            f"[LmArenaScanner] Live SSR summary: urls_with_models={diag_urls_ok}/{len(self.ARENA_URLS)} "
            f"models={diag_models_total} rsc_ckpts={diag_ckpts_total}"
        )
        for sample in diag_empty_samples:
            print(f"[LmArenaScanner] Empty SSR diagnostic: {sample}")
        new_diag = {
            "urls_with_models": diag_urls_ok,
            "urls_total": len(self.ARENA_URLS),
            "models": diag_models_total,
            "rsc_ckpts": diag_ckpts_total,
            "empty_samples": diag_empty_samples,
        }
        prev_diag = baselines.get("arena_live_ssr_diag")
        if prev_diag != new_diag:
            baselines["arena_live_ssr_diag"] = new_diag
            changed = True

        if fetched_any:
            already_known_canon = {
                _canonical_model_slug(x) for x in baselines.get("arena_leaderboard_models_v2", [])
            } | {
                _canonical_model_slug(x) for x in baselines.get("litellm_keys", [])
            }
            added_names = [
                k for k in merged_map
                if k not in prev_keys
                and _canonical_model_slug(k) not in already_known_canon
                and not is_legacy_model_id(k)
            ] if prev_keys else []

            emitted_scout_uuids: Set[str] = set()
            for name in added_names:
                meta = merged_map[name]
                org = meta.get("org") or "unknown"
                prov = meta.get("provider") or "unknown"
                mid = meta.get("model_id") or ""
                caps = meta.get("caps") or "chat"
                is_code = meta.get("route") == "code" or name.startswith("fe-")
                uuid_ms = self._decode_uuidv7_ms(mid)
                uuid_ts = self._decode_uuidv7_iso(mid, include_seconds=True)
                if uuid_ms is not None and (now_ms - uuid_ms) > 14 * 86_400_000:
                    print(f"[LmArenaScanner] Skipping old re-exposed Arena model {name} (DB minted {uuid_ts})")
                    continue
                for _, obs_u in observed_by_pub.get(name, []):
                    emitted_scout_uuids.add(obs_u)
                if uuid_ms is not None:
                    emitted_scout_uuids.add(mid.strip().lower())

                q_name = urllib.parse.quote(name, safe="")
                deep_url = (
                    f"https://arena.ai/code?mode=direct&model={q_name}"
                    if is_code
                    else f"https://arena.ai/?mode=direct&model={q_name}"
                )
                meta_parts = [f"Org: {org}", f"Provider: {prov}"]
                if mid:
                    meta_parts.append(f"ID: {mid}")
                if uuid_ts:
                    meta_parts.append(f"DB minted {uuid_ts}")

                prov_name, prov_slug, accent_col = self._arena_provider_meta(org, name)
                sig = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
                cards.append(
                    {
                        "id": f"arena-scout-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "lmarena",
                        "header": f"ARENA.AI LIVE MODEL SCOUT · {prov_name if prov_slug != 'modelsdev' else 'NEXT.JS RSC STREAM'}",
                        "title": f"New Model Found on Arena: {name}",
                        "subtitle": f"Detected in {'Arena Code (/code)' if is_code else 'arena.ai'} initialModels RSC stream ({caps})",
                        "build_label": "Arena Metadata",
                        "build_transition": " · ".join(meta_parts),
                        "models": [
                            {
                                "id": f"org:{org} · {prov}",
                                "name": name,
                                "org": org,
                            }
                        ],
                        "evidence": f"{'arena.ai/code' if is_code else 'arena.ai'} -> self.__next_f.push (initialModels)",
                        "source_text": "live Arena (arena.ai) Next.js RSC model config.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": prov_name,
                        "provider_slug": prov_slug,
                        "accent_color": accent_col,
                        "links": [{"label": "Open on Arena.ai", "url": deep_url}],
                        "detected_at": now_iso,
                    }
                )

            # Channel 2: Silent RFC 9562 UUIDv7 checkpoint hot-swaps & disguised RSC environment/canary checkpoints
            if prev_keys:
                fresh_ckpts: Dict[str, Dict[str, Any]] = {}
                prev_base_map: Dict[str, List[str]] = {}
                for pk in prev_keys:
                    bk = strip_variants(normalize(pk))
                    if bk:
                        prev_base_map.setdefault(bk, []).append(pk)
                release_catalog = get_catalog()
                disguised_min_cutoff = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
                ignored_onboarding_uuids: Set[str] = set()

                def _is_disguised_old_slot(slot_name: str) -> bool:
                    base_k = strip_variants(normalize(slot_name))
                    if base_k and prev_base_map.get(base_k):
                        return True
                    rel_hit = release_catalog.released_on(slot_name) if release_catalog is not None else None
                    return bool(rel_hit and rel_hit[0] < disguised_min_cutoff)

                # 2a. Existing publicName (or newly added old-slug alias like 'gemini-3.8-flash') receiving a fresh UUIDv7
                for pub_name, obs_pairs in observed_by_pub.items():
                    if pub_name in added_names or is_legacy_model_id(pub_name):
                        continue
                    prev_entry = prev_map.get(pub_name) or {}
                    curr_entry = merged_map.get(pub_name) or {}
                    prev_primary_raw = str(prev_entry.get("model_id") or "").strip().lower()
                    prev_primary_uid = prev_primary_raw if self._decode_uuidv7_ms(prev_primary_raw) is not None else ""
                    if not prev_primary_uid:
                        for cand in prev_entry.get("seen_ids") or []:
                            cs = str(cand or "").strip().lower()
                            if self._decode_uuidv7_ms(cs) is not None:
                                prev_primary_uid = cs
                                break
                    # Any unseen RFC 9562 UUIDv7 minted within the last 14 days (7 days for newly added old-slug slots)
                    # is a genuine new checkpoint, even if a sibling checkpoint minted seconds later was tested first!
                    max_window_ms = (14 if pub_name in prev_keys else 7) * 86_400_000

                    slot_candidates: List[Tuple[str, str, int]] = []
                    seen_slot_u: Set[str] = set()
                    for obs_route, uid in obs_pairs:
                        if uid in known_uuidv7s or uid in emitted_scout_uuids or uid in fresh_ckpts or uid in seen_slot_u:
                            continue
                        u_ms = self._decode_uuidv7_ms(uid)
                        if u_ms is None or (now_ms - u_ms) > max_window_ms or u_ms > now_ms + 3_600_000:
                            continue
                        seen_slot_u.add(uid)
                        slot_candidates.append((obs_route, uid, u_ms))
                    if not slot_candidates:
                        continue

                    # Skip routine first-time Arena onboarding of a newly launched public model (e.g. already in
                    # litellm_keys from yesterday's release, single initial UUIDv7, no prior Arena slot/sibling).
                    if pub_name not in prev_keys and len(slot_candidates) == 1 and not _is_disguised_old_slot(pub_name):
                        ignored_onboarding_uuids.update(uid for _, uid, _ in slot_candidates)
                        continue

                    for obs_route, uid, u_ms in slot_candidates:
                        fresh_ckpts[uid] = {
                            "uuid": uid,
                            "mint_ms": u_ms,
                            "mint_iso_sec": self._decode_uuidv7_iso(uid, include_seconds=True),
                            "host_name": pub_name,
                            "prev_uuid": prev_primary_uid,
                            "prev_mint_iso": self._decode_uuidv7_iso(prev_primary_uid, include_seconds=True),
                            "org": str(curr_entry.get("org") or "unknown"),
                            "provider": str(curr_entry.get("provider") or "unknown"),
                            "caps": str(curr_entry.get("caps") or "chat"),
                            "route": obs_route,
                            "discovery_kind": "swap" if pub_name in prev_keys else "disguised-slot",
                        }

                # 2b. Hidden / environment / canary checkpoints in RSC stream outside standard initialModels
                hidden_host_counts: Dict[str, int] = {}
                for uid, hc in hidden_rsc_hits.items():
                    if uid in known_uuidv7s or uid in emitted_scout_uuids or uid in ignored_onboarding_uuids or uid in fresh_ckpts:
                        continue
                    hn = str(hc.get("host_name") or "").strip()
                    if hn:
                        hidden_host_counts[hn] = hidden_host_counts.get(hn, 0) + 1

                for uid, hc in hidden_rsc_hits.items():
                    if uid in known_uuidv7s or uid in emitted_scout_uuids or uid in ignored_onboarding_uuids or uid in fresh_ckpts:
                        continue
                    host_name = str(hc.get("host_name") or "").strip()
                    if host_name and is_legacy_model_id(host_name):
                        continue
                    if (
                        host_name
                        and host_name not in prev_keys
                        and _canonical_model_slug(host_name) in already_known_canon
                        and hidden_host_counts.get(host_name, 0) == 1
                        and not _is_disguised_old_slot(host_name)
                    ):
                        continue
                    prev_entry = prev_map.get(host_name) or {}
                    prev_uid = str(prev_entry.get("model_id") or "").strip().lower()
                    prev_ms = self._decode_uuidv7_ms(prev_uid)
                    u_ms = int(hc["mint_ms"])
                    fresh_ckpts[uid] = {
                        "uuid": uid,
                        "mint_ms": u_ms,
                        "mint_iso_sec": self._decode_uuidv7_iso(uid, include_seconds=True),
                        "host_name": host_name,
                        "prev_uuid": prev_uid if prev_ms is not None else "",
                        "prev_mint_iso": self._decode_uuidv7_iso(prev_uid, include_seconds=True) if prev_ms is not None else "",
                        "org": str(hc.get("org") or prev_entry.get("org") or "unknown"),
                        "provider": str(hc.get("provider") or prev_entry.get("provider") or "unknown"),
                        "caps": str(hc.get("caps") or prev_entry.get("caps") or "chat"),
                        "route": str(hc.get("route") or "chat"),
                        "discovery_kind": "rsc-hidden",
                    }

                # Group parallel/A-B checkpoints discovered in the same scan by (org, host_family)
                grouped_ckpts: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
                for item in fresh_ckpts.values():
                    org_key = (item["org"] or "unknown").strip().lower()
                    fam_key = self._checkpoint_host_family(item["host_name"], org_key)
                    grouped_ckpts.setdefault((org_key, fam_key), []).append(item)

                for (org_key, fam_key), grp in grouped_ckpts.items():
                    grp.sort(key=lambda x: (x["mint_ms"], x["uuid"]))
                    first_item = grp[0]
                    org_raw = first_item["org"]
                    prov_raw = first_item["provider"]
                    host_raw = first_item["host_name"]
                    prov_name, prov_slug, accent_col = self._arena_provider_meta(org_raw, host_raw or fam_key)
                    any_code = any(x["route"] == "code" or x["host_name"].startswith("fe-") for x in grp)
                    any_image = any(x["route"] == "image" for x in grp)
                    any_video = any(x["route"] == "video" for x in grp)
                    if any_code:
                        arena_surface = "Arena Code (/code)"
                    elif any_image:
                        arena_surface = "Image Arena (/image)"
                    elif any_video:
                        arena_surface = "Video Arena (/video)"
                    else:
                        arena_surface = "arena.ai"
                    has_prev_swap = any(bool(x.get("prev_uuid")) or x.get("discovery_kind") == "swap" for x in grp)

                    if host_raw:
                        distinct_hosts = list(dict.fromkeys(x["host_name"] for x in grp if x["host_name"]))
                        display_host = distinct_hosts[0] if len(distinct_hosts) == 1 else fam_key
                        if has_prev_swap:
                            if len(grp) > 1:
                                title = f"Silent Arena Checkpoint Swap Under {display_host} ({len(grp)} New UUIDv7s)"
                            else:
                                title = f"Silent Arena Checkpoint Swap Under {display_host} ({first_item['uuid'][:8]})"
                            header_prefix = "ARENA.AI SILENT CHECKPOINT SWAP"
                        elif len(grp) > 1:
                            title = f"Parallel Arena A/B Checkpoints Under {display_host} ({len(grp)} New UUIDv7s)"
                            header_prefix = "ARENA.AI PARALLEL CHECKPOINTS"
                        else:
                            title = f"Stealth Arena Checkpoint Under {display_host} ({first_item['uuid'][:8]})"
                            header_prefix = "ARENA.AI STEALTH CHECKPOINT"
                    else:
                        display_host = ""
                        title = (
                            f"Stealth Arena Canary Checkpoint ({prov_name} · {len(grp)} New UUIDv7s)"
                            if len(grp) > 1
                            else f"Stealth Arena Canary Checkpoint ({prov_name} · {first_item['uuid'][:8]})"
                        )
                        header_prefix = "ARENA.AI STEALTH CANARY CHECKPOINT"

                    header_suffix = prov_name if prov_slug != "modelsdev" else "UUIDV7 FORENSICS"
                    prev_note = (
                        f"; baseline {first_item['prev_uuid'][:8]} minted {first_item['prev_mint_iso']}"
                        if first_item.get("prev_uuid") and first_item.get("prev_mint_iso")
                        else ""
                    )
                    subtitle = (
                        f"{len(grp)} newly minted RFC 9562 UUIDv7 checkpoint{'s' if len(grp) != 1 else ''} "
                        f"detected {'under ' + display_host + ' ' if display_host else ''}on {arena_surface} "
                        f"(Org: {org_raw}, Provider: {prov_raw}{prev_note})"
                    )

                    trans_parts = [f"{x['uuid'][:8]} ({x['mint_iso_sec']})" for x in grp[:4]]
                    if len(grp) > 4:
                        trans_parts.append(f"+{len(grp) - 4} more")
                    if first_item.get("prev_uuid"):
                        build_transition = f"{first_item['prev_uuid'][:8]} -> " + ", ".join(trans_parts)
                    else:
                        build_transition = " · ".join(trans_parts)

                    card_models: List[Dict[str, Any]] = []
                    for idx, x in enumerate(grp):
                        slot_slug = self._normalize_slot_for_id(x["host_name"], org_raw)
                        short_u = x["uuid"][:8]
                        m_id = f"{slot_slug}-ckpt-{short_u}"
                        pretty_base = (
                            humanize_model_id(slot_slug)
                            if "-" in slot_slug and not slot_slug.endswith("-arena")
                            else (x["host_name"] or f"{prov_name.title()} Arena Canary")
                        )
                        ckpt_tag = f"Checkpoint {chr(65 + idx)}" if len(grp) > 1 and idx < 26 else "Stealth Checkpoint"
                        card_models.append(
                            {
                                "id": m_id,
                                "name": f"{pretty_base} — Stealth Checkpoint ({ckpt_tag}: {x['uuid']} · minted {x['mint_iso_sec']})",
                                "host_slot": x["host_name"],
                                "uuid": x["uuid"],
                                "minted_at": x["mint_iso_sec"],
                                "prev_uuid": x["prev_uuid"],
                                "prev_minted_at": x["prev_mint_iso"],
                                "org": org_raw,
                                "arena_provider": prov_raw,
                            }
                        )

                    if display_host and display_host in merged_map:
                        q_host = urllib.parse.quote(display_host, safe="")
                        if any_code:
                            deep_url = f"https://arena.ai/code?mode=direct&model={q_host}"
                        elif any_image:
                            deep_url = f"https://arena.ai/image?mode=direct&model={q_host}"
                        elif any_video:
                            deep_url = f"https://arena.ai/video?mode=direct&model={q_host}"
                        else:
                            deep_url = f"https://arena.ai/?mode=direct&model={q_host}"
                    else:
                        if any_code:
                            deep_url = "https://arena.ai/code"
                        elif any_image:
                            deep_url = "https://arena.ai/image"
                        elif any_video:
                            deep_url = "https://arena.ai/video"
                        else:
                            deep_url = "https://arena.ai/?mode=direct"

                    sig = hashlib.sha256(",".join(x["uuid"] for x in grp).encode("utf-8")).hexdigest()[:10]
                    cards.append(
                        {
                            "id": f"arena-ckpt-swap-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "lmarena",
                            "header": f"{header_prefix} · {header_suffix}",
                            "title": title,
                            "subtitle": subtitle,
                            "build_label": "UUIDv7 Forensics",
                            "build_transition": build_transition,
                            "models": card_models,
                            "evidence": (
                                f"{'arena.ai/code' if any_code else 'arena.ai'} -> "
                                f"self.__next_f.push ({'RSC environment/canary' if first_item['discovery_kind'] == 'rsc-hidden' else 'initialModels UUIDv7 diff'})"
                            ),
                            "source_text": "live Arena (arena.ai) Next.js RSC stream & RFC 9562 UUIDv7 timestamp forensics.",
                            "disclaimer_1": (
                                "Verified newly minted RFC 9562 UUIDv7 model checkpoint(s) attached to an Arena slot or environment."
                            ),
                            "disclaimer_2": (
                                "Labs frequently A/B-test unreleased frontier checkpoints under existing Arena publicName slots prior to launch."
                            ),
                            "provider_name": prov_name,
                            "provider_slug": prov_slug,
                            "accent_color": accent_col,
                            "links": [{"label": "Open on Arena.ai", "url": deep_url}],
                            "detected_at": now_iso,
                        }
                    )

            prev_seen_set = set(baselines.get("arena_seen_uuidv7s", []))
            if merged_map != prev_map or curr_seen_uuidv7s != prev_seen_set:
                baselines["arena_initial_models"] = merged_map
                baselines["arena_seen_uuidv7s"] = sorted(curr_seen_uuidv7s)
                changed = True

        return cards, changed

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        cards, changed = self._scan_live_initial_models(baselines)

        # Scan official lmarena-ai/leaderboard-dataset ONLY for new model diffs & unreleased models (like gemini-nano-banana-2.1)
        try:
            meta = _http_get_json("https://huggingface.co/api/datasets/lmarena-ai/leaderboard-dataset", timeout=12)
            last_mod = meta.get("lastModified", datetime.now(timezone.utc).isoformat())
        except Exception:
            last_mod = datetime.now(timezone.utc).isoformat()

        # Top-200 window of every arena's "overall" table. The baseline only ever grows, so a released model drifting
        # back into the window is never re-reported; the engine's novelty filter drops anything already public.
        all_discovered: Dict[str, str] = {}
        per_config_discovered: Dict[str, Set[str]] = {}
        seeded_configs = set(
            baselines.get(
                "arena_leaderboard_seeded_configs",
                ["text", "webdev", "agent", "vision", "search", "text_to_image", "image_edit"],
            )
        )
        for cfg, cfg_label in self.HF_ARENA_CONFIGS:
            try:
                cfg_models: Set[str] = set()
                for offset in (0, 100):
                    url = (
                        "https://datasets-server.huggingface.co/rows?dataset=lmarena-ai/leaderboard-dataset"
                        f"&config={cfg}&split=latest&offset={offset}&length=100"
                    )
                    data = _http_get_json(url, timeout=15)
                    rows = [r["row"] for r in data.get("rows", []) if isinstance(r, dict) and "row" in r]
                    for r in rows:
                        rn = str(r.get("model_name", ""))
                        if rn and r.get("category", "overall") == "overall":
                            all_discovered.setdefault(rn, cfg_label)
                            cfg_models.add(rn)
                    if len(rows) < 100 or any(r.get("category", "overall") != "overall" for r in rows):
                        break
                if cfg_models:
                    per_config_discovered[cfg] = cfg_models
            except Exception as exc:
                print(f"[LmArenaScanner] HF leaderboard warning ({cfg}): {exc}")

        if all_discovered:
            # v2 = never-forget union over the top-200 window (v1 was a top-85 snapshot); first sight seeds silently
            baselines.pop("arena_leaderboard_models", None)
            prev_lb = set(baselines.get("arena_leaderboard_models_v2", []))
            # Silently seed any newly added HF arena configs on their first successful fetch
            newly_seeded_models: Set[str] = set()
            for cfg, cfg_models in per_config_discovered.items():
                if cfg not in seeded_configs:
                    newly_seeded_models.update(cfg_models)
                    seeded_configs.add(cfg)
                    changed = True
            if changed or "arena_leaderboard_seeded_configs" not in baselines:
                baselines["arena_leaderboard_seeded_configs"] = sorted(seeded_configs)
            curr_lb = sorted(prev_lb | set(all_discovered))
            added_lb = [
                m for m in sorted(all_discovered)
                if m not in prev_lb and m not in newly_seeded_models
            ] if prev_lb else []
            released_canon = {_canonical_model_slug(x) for x in baselines.get("litellm_keys", [])}
            added_lb = [
                m for m in added_lb
                if not is_legacy_model_id(m.lower())
                and not re.search(r"20(?:2[0-5])[01][0-9][0-3][0-9]", m)
                and _canonical_model_slug(m) not in released_canon
            ]
            if set(curr_lb) != prev_lb:
                baselines["arena_leaderboard_models_v2"] = curr_lb
                changed = True

            if added_lb:
                sig = hashlib.sha256(",".join(added_lb[:10]).encode("utf-8")).hexdigest()[:8]
                cards.append(
                    {
                        "id": f"lmarena-lb-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "lmarena",
                        "header": "ARENA.AI NEW MODEL DIFF · LMARENA",
                        "title": f"New Model(s) Added to Arena ({added_lb[0]})",
                        "subtitle": "Newly added models in official lmarena-ai/leaderboard-dataset",
                        "build_label": "Arena Diff",
                        "build_transition": f"+{len(added_lb)} new Arena models",
                        "models": [{"id": m, "name": f"{m} ({all_discovered.get(m, 'Arena')})"} for m in added_lb[:8]],
                        "evidence": "huggingface.co/datasets/lmarena-ai/leaderboard-dataset",
                        "source_text": "official LMArena (arena.ai) Hugging Face dataset.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": "ARENA.AI",
                        "provider_slug": "modelsdev",
                        "accent_color": "#10b981",
                        "links": [{"label": "LMArena Dataset", "url": "https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset"}],
                        "detected_at": last_mod,
                    }
                )

        if changed:
            _save_baselines(baselines)

        return cards


class OpenAiApiSpecScanner:
    """
    OpenAI's published OpenAPI spec (github.com/openai/openai-openapi). Flags new model IDs, and models that the
    prose already names before they exist as IDs ("Supports GPT Image 2.5 and 2.6" while only 2.5 is an ID).
    """

    SPEC_URL = "https://raw.githubusercontent.com/openai/openai-openapi/main/openapi.yaml"
    PAGE_URL = "https://github.com/openai/openai-openapi/blob/main/openapi.yaml"
    ID_RE = re.compile(r"(?<![\w.-])(?:gpt|chatgpt|sora|codex|computer-use|o[1-9])(?:-[a-z0-9.]+)*(?![\w-])")
    PROSE_RE = re.compile(
        r"\b(GPT[- ]Image|GPT|Sora)[- ](\d+(?:\.\d+)?)((?:\s*(?:,|and|or|/)\s*\d+(?:\.\d+)?)*)"
        r"(?:[- ](mini|nano|pro|codex)\b)?"
    )

    @classmethod
    def extract(cls, spec: str) -> Tuple[Set[str], Dict[str, Tuple[str, str]]]:
        """Return (model IDs, {slug: (display name, context sentence)} for models named in prose)."""
        ids = {m.group(0) for m in cls.ID_RE.finditer(spec) if not m.group(0).endswith(".")}
        prose: Dict[str, Tuple[str, str]] = {}
        for m in cls.PROSE_RE.finditer(spec):
            family, first, rest, tier = m.group(1), m.group(2), m.group(3) or "", m.group(4)
            fam_display = "GPT Image" if family.lower().replace("-", " ") == "gpt image" else family
            for ver in [first, *re.findall(r"\d+(?:\.\d+)?", rest)]:
                display = f"{fam_display} {ver}" if fam_display != "GPT" else f"GPT-{ver}"
                if tier:
                    display += f" {tier}"
                slug = display.lower().replace(" ", "-")
                if slug not in prose:
                    start = spec.rfind("description:", 0, m.start())
                    start = start + len("description:") if 0 <= m.start() - start < 800 else max(m.start() - 200, 0)
                    end = spec.find(".", m.end())
                    end = end + 1 if 0 <= end - m.end() < 200 else m.end()
                    prose[slug] = (display, " ".join(spec[start:end].split())[:400])
        return ids, prose

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state = baselines.get("openai_api_spec", {})
        hdrs = {"User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)"}
        if state.get("etag"):
            hdrs["If-None-Match"] = state["etag"]
        try:
            with urllib.request.urlopen(urllib.request.Request(self.SPEC_URL, headers=hdrs), timeout=30) as resp:
                spec = resp.read().decode("utf-8", "ignore")
                etag = resp.headers.get("ETag", "")
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return []
            raise

        ids, prose = self.extract(spec)
        seeded = bool(state.get("ids"))
        prev_ids = set(state.get("ids", []))
        reported = set(state.get("prose_reported", []))
        new_ids = sorted(ids - prev_ids) if seeded else []
        # Named in prose but not (yet) an ID or the prefix of one: announced ahead of the API
        prose_only = sorted(
            s for s in prose
            if s not in reported and not any(i == s or i.startswith(s + "-") for i in ids)
        )

        cards: List[Dict[str, Any]] = []
        now_iso = datetime.now(timezone.utc).isoformat()
        for slug in prose_only:
            display, ctx = prose[slug]
            cards.append(self._card(f"openai-spec-prose-{slug}", f"{display} named in OpenAI's API spec",
                                    "Mentioned in API reference text before it exists as a model ID",
                                    [{"id": slug, "name": display}], ctx, now_iso))
        if new_ids:
            sig = hashlib.sha256(",".join(new_ids).encode("utf-8")).hexdigest()[:8]
            cards.append(self._card(f"openai-spec-ids-{sig}", f"New model ID in OpenAI's API spec: {new_ids[0]}",
                                    f"+{len(new_ids)} model ID(s) in openapi.yaml",
                                    [{"id": i, "name": humanize_model_id(i)} for i in new_ids[:10]], "", now_iso))

        baselines["openai_api_spec"] = {
            "etag": etag,
            "ids": sorted(ids | prev_ids),
            "prose_reported": sorted(reported | set(prose_only)),
        }
        _save_baselines(baselines)
        return cards

    def _card(self, cid: str, title: str, subtitle: str, models: List[Dict[str, str]], ctx: str, now_iso: str) -> Dict[str, Any]:
        return {
            "id": cid,
            "category": "cli-sdk-diff",
            "scanner": "openai-spec",
            "header": "OPENAI API SPEC · OPENAI",
            "title": title,
            "subtitle": subtitle,
            "build_label": "OpenAI API spec",
            "build_transition": "openai/openai-openapi · main",
            "models": models,
            "evidence": "github.com/openai/openai-openapi/blob/main/openapi.yaml",
            "source_text": ctx or "OpenAI's published OpenAPI specification.",
            "disclaimer_1": "",
            "disclaimer_2": "",
            "provider_name": "OPENAI",
            "provider_slug": "openai",
            "accent_color": "#10a37f",
            "links": [{"label": "openai-openapi spec", "url": self.PAGE_URL}],
            "detected_at": now_iso,
        }


class HighAlphaLeakChannelsScanner:
    """
    Covers the 6 high-alpha pre-release leak channels verified from RAGtrack, aitracker.bot & TestingCatalog:
      1. Zero-key stealth & multi-lab gateways (`opencode.ai/zen/v1/models`, `ai-gateway.vercel.sh/v1/models`)
      2. Desktop IDE build string differs (Cursor Linux REH archive & Devin/Windsurf Stable + Next builds)
      3. GitHub Copilot CLI release & prerelease notes (`github/copilot-cli/releases`)
      4. Inference engine open + closed PR leak watcher (`vllm`, `sglang`, `TensorRT-LLM`, `transformers` with `state=all`)
      5. Direct official provider `/v1/models` & Gemini `v1alpha/models` + `v1beta/models` API pollers
      6. Google AI Studio (`boq-makersuite`) & Gemini Web (`boq-gemini-web-uiserver`) JS bundle route & Mendel flag differ
    """

    OPENCODE_ZEN_URL = "https://opencode.ai/zen/v1/models"
    VERCEL_GATEWAY_URL = "https://ai-gateway.vercel.sh/v1/models"
    DEEPINFRA_MODELS_URL = "https://api.deepinfra.com/v1/openai/models"
    CHUTES_MODELS_URL = "https://llm.chutes.ai/v1/models"
    MODELS_DEV_CATALOG_URL = "https://models.dev/api.json?type=all"
    KEYLESS_PROVIDER_POLL_SECONDS = 180
    KEYLESS_DISCOVERY_PROVIDERS: Dict[str, Tuple[str, str]] = {
        "togetherai": ("Together AI", "https://api.together.xyz/models"),
        "opencode-go": ("OpenCode Go", "https://opencode.ai/docs/go/"),
        "baseten": ("Baseten", "https://www.baseten.co/library/"),
        "fireworks-ai": ("Fireworks AI", "https://fireworks.ai/models"),
        "siliconflow": ("SiliconFlow", "https://siliconflow.com/models"),
        "thinkingmachines": ("Thinking Machines", "https://thinkingmachines.ai"),
        "stepfun": ("StepFun", "https://platform.stepfun.com"),
        "stepfun-ai": ("StepFun", "https://platform.stepfun.com"),
        "minimax": ("MiniMax", "https://platform.minimax.io"),
        "minimax-cn": ("MiniMax", "https://platform.minimaxi.com"),
    }
    MODELSCOPE_API_URL = "https://www.modelscope.cn/api/v1/models/"
    MODELSCOPE_API_ENDPOINTS: Tuple[str, ...] = (
        "https://www.modelscope.cn/api/v1/models/",
        "https://www.modelscope.ai/api/v1/models/",
    )
    MODELSCOPE_POLL_SECONDS = 600
    MODELSCOPE_MAX_AGE_DAYS = 90
    MODELSCOPE_MAX_CARDS_PER_ORG = 4
    MODELSCOPE_MAX_SEEN_PER_ORG = 300
    MODELSCOPE_ORGS: List[Tuple[str, str, str, str]] = [
        ("Qwen", "QWEN · ALIBABA", "qwen", "#a855f7"),
        ("deepseek-ai", "DEEPSEEK AI", "deepseek", "#06b6d4"),
        ("ZhipuAI", "Z.AI · ZHIPU GLM", "zai", "#14b8a6"),
        ("MiniMax", "MINIMAX", "minimax", "#ec4899"),
        ("stepfun-ai", "STEPFUN AI", "opensource", "#0ea5e9"),
        ("XiaomiMiMo", "XIAOMI MIMO", "opensource", "#f97316"),
        ("MoonshotAI", "MOONSHOT · KIMI", "kimi", "#6366f1"),
        ("Tencent-Hunyuan", "TENCENT HUNYUAN", "opensource", "#3b82f6"),
        ("PaddlePaddle", "BAIDU · ERNIE", "opensource", "#2932e1"),
        ("ByteDance-Seed", "BYTEDANCE SEED", "bytedance", "#06b6d4"),
        ("sand-ai", "SAND AI · MAGI", "sandai", "#f43f5e"),
        ("InclusionAI", "ANT GROUP", "opensource", "#1677ff"),
        ("OpenBMB", "OPENBMB · MINICPM", "opensource", "#f97316"),
        ("01ai", "01.AI · YI", "opensource", "#10b981"),
        ("SenseTime", "SENSETIME", "opensource", "#8b5cf6"),
        ("BAAI", "BAAI", "opensource", "#2563eb"),
    ]
    MODELSCOPE_NOISE_RE = re.compile(
        r"(?:sdg-export|libero|laughter|prompt-guard|test-repo|dummy|probe|dataset|benchmark|-gguf$|-awq$|-gptq$)",
        re.IGNORECASE,
    )

    CHATGPT_WORKSPACE_POLL_SECONDS = 120
    CHATGPT_WORKSPACE_URLS: Tuple[str, ...] = (
        "https://chatgpt.com/codex/enterprise",
        "https://chatgpt.com/codex/pricing",
    )
    CHATGPT_WORKSPACE_GENERIC_SLUGS: Set[str] = {
        "early-access", "pro", "reasoning", "default", "auto", "all",
    }
    CHATGPT_WORKSPACE_PERM_RE = re.compile(
        r"chatgpt\.workspace\.model\.([A-Za-z0-9._-]+)"
    )
    CHATGPT_WORKSPACE_TAIL_RE = re.compile(
        r"^(.+?)\.(access|reasoning\..+|speed\..+|instant\.access)$"
    )
    CHATGPT_WORKSPACE_CONFIG_VER_RE = re.compile(
        r'\\?"3583985244\\?"\s*:\s*\{[^}]{0,260}\\?"version\\?"\s*:\s*(\d+)'
    )

    def __init__(self) -> None:
        self.source_health: Dict[str, Any] = {}
        self._health_lock = threading.RLock()

    def _record_source_health(self, name: str, status: str, reason: str = "") -> None:
        with self._health_lock:
            self.source_health[name] = {
                "status": status,
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "reason": reason,
            }

    CURSOR_TRACKS = [
        ("stable", "https://www.cursor.com/api/download?platform=linux-x64&releaseTrack=stable"),
        ("dev", "https://www.cursor.com/api/download?platform=linux-x64&releaseTrack=dev"),
    ]
    WINDSURF_TRACKS = [
        ("stable", "https://windsurf-stable.codeium.com/api/update/linux-x64/stable/latest"),
        ("next", "https://windsurf-stable.codeium.com/api/update/linux-x64/next/latest"),
    ]
    DEVIN_CLI_MANIFEST_URL = "https://static.devin.ai/cli/current/manifest.json"
    DEVIN_CLI_CASK_URL = "https://raw.githubusercontent.com/Homebrew/homebrew-cask/master/Casks/d/devin-cli.rb"

    ENGINE_PR_REPOS = [
        ("vllm-project/vllm", "vLLM PR"),
        ("sgl-project/sglang", "SGLang PR"),
        ("NVIDIA/TensorRT-LLM", "TensorRT-LLM PR"),
        ("huggingface/transformers", "HF Transformers PR"),
        ("ggml-org/llama.cpp", "llama.cpp PR"),
        ("ollama/ollama", "Ollama PR"),
        ("NVIDIA-NeMo/NeMo", "NVIDIA NeMo PR"),
        ("mistralai/mistral-vibe", "Mistral Vibe PR"),
        ("Physical-Intelligence/openpi", "Physical Intelligence PR"),
    ]

    GITHUB_SCRUB_WATCH_REPOS: Tuple[Tuple[str, str], ...] = (
        ("openai", "codex"),
        ("anthropics", "claude-code"),
        ("google-gemini", "gemini-cli"),
        ("BerriAI", "litellm"),
        ("vllm-project", "vllm"),
        ("sgl-project", "sglang"),
    )
    # Only first-party lab repos alert Discord directly on PR-body edit scrubs; third-party
    # proxy/engine repos (litellm, vllm, sglang) stay web-only to prevent QA config alias spam.
    GITHUB_SCRUB_FIRST_PARTY_OWNERS: Set[str] = {"openai", "anthropics", "google-gemini"}
    _GITHUB_SCRUB_YAML_ALIAS_LINE_RE = re.compile(
        r"""^\s*(?:-\s*)?["']?model_name["']?\s*:.*$""",
        re.IGNORECASE | re.MULTILINE,
    )
    _GITHUB_SCRUB_SHORT_TEST_CODE_RE = re.compile(
        r"^(?:gemini|gpt|claude|grok|deepseek|qwen|glm|kimi|minimax)-([a-z]{1,3})-\d+$",
        re.IGNORECASE,
    )
    _GITHUB_SCRUB_ALLOWED_SHORT_SUBFAMILY: Set[str] = {
        "pro", "max", "air", "oss", "tts", "exp", "eap",
    }
    GITHUB_SCRUB_POLL_SECONDS = 900
    _GITHUB_SCRUB_CODE_SUFFIX_RE = re.compile(
        r"(?:renderer|parser|tokenizer|processor|config|handler|kernel|wrapper|client|adapter|loader|builder|factory|manager|service)$",
        re.IGNORECASE,
    )
    _GITHUB_SCRUB_PRODUCT_SLUGS: Set[str] = {
        "gemini-code",
        "gemini-cli",
        "gemini-teams",
        "gemini-workspace",
        "gemini-enterprise",
        "claude-code",
        "claude-cli",
        "claude-desktop",
        "openai-codex",
        "chatgpt-codex",
    }
    _GITHUB_SCRUB_TEST_ALIAS_SUFFIX_RE = re.compile(
        r"(?:[-_])(?:fwd|forward|sources?|src|test\d*|mock|stub|bench(?:mark)?|eval|lane|route|router|"
        r"proxy|relay|debug|dev|local|staging|canary|shadow|fallback|backup|alias|copy|tmp|temp|smoke|sanity|qa)$",
        re.IGNORECASE,
    )
    _GITHUB_SCRUB_REAL_TIER_TOKENS: Set[str] = {
        "pro", "ultra", "max", "mini", "nano", "flash", "lite", "live", "thinking",
        "codex", "preview", "eap", "alpha", "beta", "image", "video", "audio", "tts",
        "transcribe", "embed", "embedding", "realtime", "search", "research", "robotics",
        "cyber", "healthcare", "law", "coder", "instruct", "chat", "base", "reasoning",
        "vision", "omni", "turbo", "spark", "fast", "deep", "heavy", "sonnet", "opus",
        "haiku", "fable", "mythos", "astra", "sol", "terra", "luna", "rosalind",
        "carbon", "argon", "neon", "hydrogen", "gluon", "krypton", "helium",
    }
    _DOCKER_INFRA_TOKEN_RE = re.compile(
        r"^(?:"
        r"dev|nightly|main|master|latest|stable|edge|release|prod|ci|cd|test|bench|eval|preview|"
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
    _GITHUB_SCRUB_OWNER_PROVIDER: Dict[str, Tuple[str, str, str, str]] = {
        "openai": ("OPENAI", "openai", "#10b981", "OpenAI"),
        "anthropics": ("ANTHROPIC", "anthropic", "#f97316", "Anthropic"),
        "google-gemini": ("GOOGLE", "google", "#eab308", "Google"),
    }
    _GITHUB_SCRUB_SLUG_DISPLAY: Dict[str, str] = {
        "openai": "OpenAI",
        "anthropic": "Anthropic",
        "google": "Google",
        "xai": "xAI",
        "deepseek": "DeepSeek",
        "qwen": "Qwen",
        "kimi": "Moonshot",
        "zai": "Z.ai",
        "minimax": "MiniMax",
        "meta": "Meta",
        "mistral": "Mistral",
        "nvidia": "NVIDIA",
        "microsoft": "Microsoft",
        "amazon": "Amazon",
        "cohere": "Cohere",
    }

    SLOW_POLL_LIVE_API_PROVIDERS: Dict[str, int] = {
        "cohere": 900,  # 15-min cooldown: prevents 25s fast-lane polls from tripping HTTP 429
    }

    DOCKER_HUB_REPOS = [
        ("vllm/vllm-openai", "vLLM Docker"),
        ("lmsysorg/sglang", "SGLang Docker"),
    ]
    DOCKER_HUB_POLL_SECONDS = 900
    DOCKER_HUB_MODEL_TAG_RE = re.compile(
        r"(?:qwen|glm|deepseek|minimax|gemma|llama|kimi|gpt-?oss|mistral|nemotron|phi|flux|wan|step|mimo|hunyuan|ernie|seed|claude|gemini|grok|olmo|molmo)",
        re.IGNORECASE,
    )

    CLOUD_CATALOGS_POLL_SECONDS = 1800
    AZURE_FOUNDRY_PRICES_URL = (
        "https://prices.azure.com/api/retail/prices"
        "?$filter=serviceName%20eq%20%27Foundry%20Models%27%20and%20armRegionName%20eq%20%27eastus2%27"
    )
    AZURE_FOUNDRY_SKIP_PRODUCTS = {
        "Azure AI Foundry Provisioned Throughput Reservation",
        "Managed Compute",
        "Azure OpenAI Embedding",
    }
    AZURE_FOUNDRY_NOISE_RE = re.compile(
        r"^(?:inp(?:ut)?|inpt|in|outp(?:ut)?|out|opt|cd|cached|cchd|batch|flex|std|dev|wr|longco|"
        r"dz|dzone|datazone|gl|glbl|global|regnl|rgnl|regional|us|finetuned|ft|prefill|hosting|hstng|"
        r"pp|mp|ref|initial|aud|vc|off|on|img|im|txt|to|vd|sq|ep|grader|provisioned|managed|priority|"
        r"standard|dedicated|paygo|ptu|per|1m|tokens?|unit|hour|hr|day|mo|month|yr|year|l|s|m|new|ws|"
        r"480p|720p|1080p|1440|4k|480|720|768|1080|\d+(?:-\d+)?s)$",
        re.IGNORECASE,
    )
    AZURE_FOUNDRY_SKIP_SKU_RE = re.compile(
        r"(?:^(?:Assistants-|(?:Batch|Data[-\s_]+Zone|Global|Regional)\b)|"
        r"\b(?:Provisioned|Throughput|Mngd|File[-\s_]+Search|Web[-\s_]+Search|Code[-\s_]+Interpreter|"
        r"Computer[-\s_]+Use|Speech[-\s_]+Text|Text[-\s_]+Embedding|Embedding|"
        r"Az[-\s_]+Throughput|Davinci|Whisper|tool[-\s_]+calls)\b)",
        re.IGNORECASE,
    )
    AWS_BEDROCK_PRICING_URL = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrock/current/us-east-1/index.json"

    MEDIA_BENCH_POLL_SECONDS = 1800
    MEDIA_LAB_TARGETS = [
        ("bfl", "https://api.bfl.ai/openapi.json", re.compile(r"\b(flux-(?:pro|dev|schnell|kontext|ultra|[12])[a-z0-9._-]{0,30})\b", re.IGNORECASE), "BLACK FOREST LABS", "opensource", "#e5e7eb", "BFL OpenAPI"),
        ("recraft", "https://www.recraft.ai/docs/api-reference/models", re.compile(r"\b(recraftv[2-9][a-z0-9._-]{0,24})\b", re.IGNORECASE), "RECRAFT", "opensource", "#f43f5e", "Recraft Docs"),
        ("luma", "https://docs.lumalabs.ai/docs/video-generation", re.compile(r"\b((?:ray|photon)-[1-9][a-z0-9._-]{0,24})\b", re.IGNORECASE), "LUMA LABS", "opensource", "#38bdf8", "Luma Docs"),
        ("ideogram", "https://developer.ideogram.ai/api-reference/api-reference/generate-v3", re.compile(r"\b((?:ideogram-[v0-9]|V_[2-9])[a-zA-Z0-9._-]{0,24})\b", re.IGNORECASE), "IDEOGRAM", "opensource", "#a855f7", "Ideogram Docs"),
    ]
    SWEBENCH_LEADERBOARD_URL = "https://raw.githubusercontent.com/SWE-bench/swe-bench.github.io/master/data/leaderboards.json"
    SWEBENCH_MODEL_RE = re.compile(
        r"\b("
        r"claude-(?:opus|sonnet|haiku|mythos|fable)-[456](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"gpt-[56](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"gemini-[34](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"deepseek-[vr][345](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"qwen[34](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"glm-[56](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"grok-[45](?:\.[0-9]+)?[a-z0-9._-]*|"
        r"kimi-k[234](?:\.[0-9]+)?[a-z0-9._-]*"
        r")\b",
        re.IGNORECASE,
    )

    NEWSROOM_POLL_SECONDS = 900
    NEWSROOM_FEEDS = [
        ("openai", "OPENAI", "openai", "#10b981", "https://openai.com/news/rss.xml"),
        ("deepmind", "GOOGLE DEEPMIND", "google", "#eab308", "https://deepmind.google/blog/rss.xml"),
        ("google-ai", "GOOGLE AI", "google", "#eab308", "https://blog.google/technology/ai/rss/"),
    ]
    OFFICIAL_CHANGELOG_POLL_SECONDS = 900
    # (key, provider_upper, provider_slug, color, fetch_url, display_url, parser_fmt, label)
    OFFICIAL_CHANGELOG_FEEDS = [
        (
            "claude-changelog",
            "ANTHROPIC",
            "anthropic",
            "#f97316",
            "https://claude.com/changelog",
            "https://claude.com/changelog",
            "html_h2",
            "Claude Changelog",
        ),
        (
            "anthropic-api-release-notes",
            "ANTHROPIC",
            "anthropic",
            "#f97316",
            "https://platform.claude.com/docs/en/release-notes/overview.md",
            "https://platform.claude.com/docs/en/release-notes/overview",
            "md_entries",
            "Claude Platform Release Notes",
        ),
        (
            "openai-api-changelog",
            "OPENAI",
            "openai",
            "#10b981",
            "https://developers.openai.com/api/docs/changelog.md",
            "https://platform.openai.com/docs/changelog",
            "md_entries",
            "OpenAI API Changelog",
        ),
        (
            "openai-chatgpt-release-notes",
            "OPENAI",
            "openai",
            "#10b981",
            "https://help.openai.com/en/articles/6825453-chatgpt-release-notes",
            "https://help.openai.com/en/articles/6825453-chatgpt-release-notes",
            "html_h2",
            "ChatGPT Release Notes",
        ),
        (
            "openai-model-release-notes",
            "OPENAI",
            "openai",
            "#10b981",
            "https://help.openai.com/en/articles/9624314-model-release-notes",
            "https://help.openai.com/en/articles/9624314-model-release-notes",
            "html_h2",
            "OpenAI Model Release Notes",
        ),
        (
            "gemini-api-changelog",
            "GOOGLE",
            "google",
            "#38bdf8",
            "https://aistudio.google.com/docs/changelog.md",
            "https://aistudio.google.com/docs/changelog",
            "md_entries",
            "Gemini API Changelog",
        ),
        (
            "gemini-apps-release-notes",
            "GOOGLE",
            "google",
            "#38bdf8",
            "https://gemini.google/us/release-notes/?hl=en",
            "https://gemini.google/release-notes/",
            "html_h3",
            "Gemini Apps Release Notes",
        ),
        (
            "xai-api-release-notes",
            "XAI",
            "xai",
            "#e2e8f0",
            "https://docs.x.ai/developers/release-notes.md",
            "https://docs.x.ai/developers/release-notes",
            "md_entries",
            "xAI API Release Notes",
        ),
    ]
    OFFICIAL_CHANGELOG_MODEL_RE = re.compile(
        r"\b(?:"
        r"gpt-[4567](?:\.[0-9]+)?|gpt-oss-[0-9]+b|o[345](?:-mini|-pro)?|"
        r"sora\s*[2-9]|"
        r"claude\s*(?:opus|sonnet|haiku|fable|mythos)?\s*[3456](?:\.[0-9]+)?|"
        r"gemini\s*[2345](?:\.[0-9]+)?|"
        r"gemini\s*(?:omni|transcribe|decision|robotics|embedding)(?:\s+live)?\s*[0-9]+(?:\.[0-9]+)?|"
        r"nano\s*banana\s*[2-9](?:\.[0-9]+)?|"
        r"gemma\s*[345](?:\.[0-9]+)?|veo\s*[2345]|imagen\s*[345]|lyria\s*[234]|genie\s*[234]|"
        r"grok\s*[345](?:\.[0-9]+)?|"
        r"qwen\s*[345](?:\.[0-9]+)?|"
        r"deepseek\s*[vr]?[345]|kimi\s*k?[234]|glm-[456]|minimax\s*m?[234]"
        r")\b",
        re.IGNORECASE,
    )
    _CHANGELOG_DATE_ONLY_RE = re.compile(
        r"^(?:"
        r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
        r"aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2},?\s+20\d{2}|"
        r"20\d{2}[.\-/]\d{1,2}[.\-/]\d{1,2}|"
        r"20\d{2}"
        r")$",
        re.IGNORECASE,
    )
    _CHANGELOG_BOILERPLATE = {
        "changelog",
        "release notes",
        "ai agent context",
        "table of contents",
        "on this page",
        "skip to main content",
        "related articles",
        "was this article helpful?",
    }
    NEWSROOM_MODEL_RE = re.compile(
        r"\b(?:"
        r"gpt-[456](?:\.[0-9]+)?|o[345](?:-mini|-pro)?|"
        r"sora\s*[2-9]|"
        r"claude\s*(?:opus|sonnet|haiku|fable|mythos)?\s*[3456](?:\.[0-9]+)?|"
        r"gemini\s*[2345](?:\.[0-9]+)?|gemma\s*[345](?:\.[0-9]+)?|veo\s*[2345]|imagen\s*[345]|lyria\s*[234]|genie\s*[234]|"
        r"grok\s*[345](?:\.[0-9]+)?|"
        r"qwen\s*[345](?:\.[0-9]+)?|"
        r"deepseek\s*[vr]?[345]|kimi\s*k?[234]|glm-[456]|minimax\s*m?[234]"
        r")\b",
        re.IGNORECASE,
    )

    _IDE_RODATA_SPLIT_RE = re.compile(
        rb"(?=(?:"
        rb"claude-(?:opus|sonnet|haiku|fable|mythos|donut|onigiri|odango|honeycomb|marshmallow|melon|[a-z]{3,14}-(?:[0-9]|eap\b))|"
        rb"(?<!claude-)fable-[567](?:[.-][0-9]+)?|"
        rb"composer-[2345](?:[.-][0-9]+)?|"
        rb"gpt-(?:[56789]|daybreak|rosalind|aurora)|"
        rb"astra-cyber|"
        rb"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
        rb"hyperion-(?:minimal|low|medium|high|base)|"
        rb"(?<!gemini-4-)krypton-(?:[abr]|minimal|low|medium|high|xhigh|max|base)|"
        rb"gemini-[345][.-][0-9a-z]|"
        rb"grok-[456][.-]|"
        rb"kimi-k[234]|"
        rb"deepseek-(?:v[456]|r[234])|"
        rb"glm-[567]|"
        rb"minimax-m[345]|"
        rb"mai-(?:code|[234])|"
        rb"swe-[123](?:[p.][0-9]+)?-(?:lightning|mini|medium|high|max|pro|thinking|fast)"
        rb"))"
    )

    IDE_BUNDLE_MODEL_RE = re.compile(
        rb"\b("
        rb"claude-(?:opus|sonnet|haiku|fable|mythos)-(?:[0-9a-z]|(?:\.[0-9]+|[a-z0-9_-])){1,30}|"
        rb"claude-[a-z]{3,14}-eap(?:-[a-z0-9_-]{1,16})?|"
        rb"fable-[567](?:[.-][0-9]+)?(?:-(?:[a-z0-9_-]|\.[0-9]+)+)?|"
        rb"composer-[2345](?:[.-][0-9]+)?(?:-(?:fast|mini|pro|max|thinking|high))?|"
        rb"gpt-(?:[56789]|daybreak|rosalind|aurora)(?:\.[0-9]+|[a-z0-9_-]){0,28}|"
        rb"astra-cyber(?:\.[0-9]+|[a-z0-9_-]){0,22}|"
        rb"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
        rb"hyperion-(?:minimal|low|medium|high|base)|"
        rb"(?<!gemini-4-)krypton-(?:[abr]|minimal|low|medium|high|xhigh|max|base)|"
        rb"gemini-[345](?:\.[0-9]+|[a-z0-9_-]){1,32}|"
        rb"grok-[456](?:\.[0-9]+|[a-z0-9_-]){0,25}|"
        rb"kimi-k[234](?:\.[0-9]+|[a-z0-9_-]){0,25}|"
        rb"deepseek-(?:v[456]|r[234])(?:\.[0-9]+|[a-z0-9_-]){0,25}|"
        rb"glm-[567](?:\.[0-9]+|[a-z0-9_-]){0,22}|"
        rb"minimax-m[345](?:\.[0-9]+|[a-z0-9_-]){0,22}|"
        rb"mai-(?:code|[234])(?:\.[0-9]+|[a-z0-9_-]){0,22}|"
        rb"swe-[23]-(?:lightning|mini|medium|high|max|pro)(?:\.[0-9]+|[a-z0-9_-]){0,20}"
        rb")\b"
    )

    IDE_EXCLUDED_TOKENS = {
        "composer-backed", "composer-peek", "composer-chat-script", "composer-input",
        "composer-bar", "composer-mode", "composer-panel", "gemini-3", "gemini-4",
        "gpt-5", "grok-4", "claude-opus-4", "claude-sonnet-4", "claude-haiku-4",
    }

    PR_ONBOARD_TITLE_RE = re.compile(
        r"(?:\[(?:New\s+)?Models?\]|\badd(?:s|ed|ing)?\s+(?:day-0\s+)?support\s+for\b|\bday-0\s+support\b|\bonboard(?:ing)?\b|\bsupport\s+[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|\bmodels?\s*:\s*add\b|\badd\s+[A-Za-z0-9._-]+\s+(?:model\s+|arch(?:itecture)?\s+)?support\b)",
        re.IGNORECASE,
    )
    PR_HF_SLUG_RE = re.compile(
        r"\b((?:moonshotai|deepseek-ai|Qwen|zai-org|THUDM|MiniMaxAI|openbmb|nvidia|google|meta-llama|mistralai|XiaomiMiMo|stepfun-ai|inclusionAI|CohereLabs"
        r"|openai|xai-org|microsoft|ibm-granite|meituan-longcat|baidu|tencent|ByteDance-Seed|LiquidAI|ai21labs|internlm|allenai|apple|Wan-AI|rednote-hilab"
        r"|cloudflare|NousResearch|Lightricks|BAAI|fishaudio|arcee-ai|RekaAI|kyutai|reflectionai|poolsideai|thinkingmachines|EssentialAI)"
        r"/[A-Za-z0-9][A-Za-z0-9._-]{2,48})\b"
    )
    PR_UNRELEASED_ID_RE = re.compile(
        r"\b("
        r"nemotron-?4[a-z0-9._-]{1,28}|"
        r"kimi-k3\.[1-9][a-z0-9._-]{0,22}|kimi-k4[a-z0-9._-]{0,22}|"
        r"deepseek-v4(?:\.[1-9])?-pro[a-z0-9._-]{0,16}|deepseek-v4\.[2-9][a-z0-9._-]{0,22}|deepseek-v5[a-z0-9._-]{0,22}|"
        r"gpt-6(?:\.[1-9])?-[a-z0-9._-]{2,22}|"
        r"(?:cactus|kraken|silicon)-(?:low|medium|high|xhigh|max)|"
        r"krypton-(?:[abr]|minimal|low|medium|high|xhigh|max|base)|"
        r"claude-(?:fable|opus|sonnet)-[56][a-z0-9._-]{0,22}|"
        r"gemini-4-[a-z0-9._-]{2,22}|"
        r"grok-(?:4\.[389]|5)[a-z0-9._-]{0,22}|"
        r"qwen3\.[89][a-z0-9._-]{0,22}|qwen4[a-z0-9._-]{0,22}|"
        r"glm-5\.[4-9][a-z0-9._-]{0,22}|glm-6[a-z0-9._-]{0,22}|"
        r"gemma-?4[a-z0-9._-]{0,22}|diffusiongemma[a-z0-9._-]{0,18}|embeddinggemma[23][a-z0-9._-]{0,18}|"
        r"minimax-m3\.[1-9][a-z0-9._-]{0,22}|minimax-m4[a-z0-9._-]{0,22}|"
        r"mimo-v2\.[7-9][a-z0-9._-]{0,22}|mimo-v3[a-z0-9._-]{0,22}|"
        r"minicpm-?[56][a-z0-9._-]{0,20}|minicpm-(?:ocr|v|o)-?[0-9][a-z0-9._-]{0,20}|"
        r"ernie[- ]?(?:5\.[5-9]|6)[a-z0-9._-]{0,20}"
        r")\b",
        re.IGNORECASE,
    )

    @staticmethod
    def _gh_headers() -> Dict[str, str]:
        hdrs = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "ModelPulse-Tracker/2.0",
        }
        tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        return hdrs

    def _scan_keyless_provider_discoveries(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
        now_dt: Optional[datetime] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Keyless discovery of brand-new models landing on inference & coding providers
        (Together AI, OpenCode Go, Baseten, Fireworks AI, SiliconFlow, Thinking Machines,
        StepFun, MiniMax) via models.dev/api.json without requiring paid provider API keys.
        Seeds per-provider baselines silently on first sight.
        """
        now_dt = now_dt or datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_iso = str(baselines.get("mdev_provider_discoveries_last_checked") or "").strip()
        if last_iso:
            try:
                last_dt = datetime.fromisoformat(last_iso.replace("Z", "+00:00"))
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                if (now_dt - last_dt).total_seconds() < self.KEYLESS_PROVIDER_POLL_SECONDS:
                    self._record_source_health("keyless-provider-catalogs", "ok", "cooldown")
                    return [], False
            except Exception:
                pass

        try:
            mdev_doc = _http_get_json(self.MODELS_DEV_CATALOG_URL, timeout=15)
        except Exception as exc:
            self._record_source_health("keyless-provider-catalogs", "failed", type(exc).__name__)
            return [], False
        if not isinstance(mdev_doc, dict) or not mdev_doc:
            self._record_source_health("keyless-provider-catalogs", "failed", "empty_response")
            return [], False

        cards: List[Dict[str, Any]] = []
        changed = False
        cutoff_14d = (now_dt - timedelta(days=14)).strftime("%Y-%m-%d")
        cutoff_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%d")
        community_re = re.compile(r"(?:uncensored|abliterat|heretic|roleplay|nsfw|venice-edition)", re.IGNORECASE)

        # Track recently released canonical slugs (<=7d) so multi-gateway rollouts (e.g. OpenCode Go -> Vercel)
        # aren't prematurely suppressed by models_dev entering known_canon earlier the same day.
        recent_canon_map: Dict[str, str] = {
            str(k): str(v)
            for k, v in (baselines.get("mdev_recent_canonical") or {}).items()
            if str(v) >= cutoff_7d
        }
        for prov_obj in mdev_doc.values():
            if not isinstance(prov_obj, dict) or not isinstance(prov_obj.get("models"), dict):
                continue
            for mid, minfo in prov_obj["models"].items():
                if not isinstance(minfo, dict):
                    continue
                rdate = str(minfo.get("release_date") or "").strip()[:10]
                if re.match(r"^\d{4}-\d{2}-\d{2}$", rdate) and rdate >= cutoff_7d:
                    canon_raw = str(minfo.get("canonical_model_id") or mid).strip()
                    c_slug = _canonical_model_slug(canon_raw)
                    if c_slug:
                        prev_d = recent_canon_map.get(c_slug, "")
                        if not prev_d or rdate < prev_d:
                            recent_canon_map[c_slug] = rdate
        if recent_canon_map != (baselines.get("mdev_recent_canonical") or {}):
            baselines["mdev_recent_canonical"] = recent_canon_map
            changed = True

        stale_canon = known_canon - set(recent_canon_map.keys())
        prov_baselines: Dict[str, List[str]] = {
            str(k): list(v)
            for k, v in (baselines.get("mdev_provider_discoveries") or {}).items()
            if isinstance(v, list)
        }

        for prov_id, (prov_label, prov_url) in self.KEYLESS_DISCOVERY_PROVIDERS.items():
            prov_obj = mdev_doc.get(prov_id)
            if not isinstance(prov_obj, dict) or not isinstance(prov_obj.get("models"), dict):
                continue
            models_dict = prov_obj["models"]
            if not models_dict:
                continue
            curr_ids = sorted(str(mid).strip() for mid in models_dict.keys() if str(mid).strip())
            had_seed = prov_id in prov_baselines
            prev_set = set(prov_baselines.get(prov_id, []))
            prev_canon_set = {_canonical_model_slug(x) for x in prev_set}

            if had_seed:
                added_entries: List[Dict[str, Any]] = []
                card_prices: List[str] = []
                max_ctx = 0
                in_mods_union: List[str] = []
                out_mods_union: List[str] = []
                diff_lines: List[str] = []

                for mid in curr_ids:
                    if mid in prev_set:
                        continue
                    minfo = models_dict.get(mid)
                    if not isinstance(minfo, dict):
                        continue
                    mname = str(minfo.get("name") or mid).strip()
                    tail = mid.split("/")[-1]
                    if is_legacy_model_id(tail) or community_re.search(f"{mid} {mname}"):
                        continue
                    rdate = str(minfo.get("release_date") or "").strip()[:10]
                    if re.match(r"^\d{4}-\d{2}-\d{2}$", rdate) and rdate < cutoff_14d:
                        continue
                    canon_raw = str(minfo.get("canonical_model_id") or mid).strip()
                    c_slug = _canonical_model_slug(canon_raw)
                    if not c_slug or c_slug in prev_canon_set or c_slug in stale_canon:
                        continue

                    limit_obj = minfo.get("limit") if isinstance(minfo.get("limit"), dict) else {}
                    ctx_len = int(limit_obj.get("context") or 0)
                    max_out = int(limit_obj.get("output") or 0)
                    in_mods, out_mods = _extract_gateway_modalities(minfo)
                    price_str = _format_gateway_pricing(minfo.get("cost"), per_million=True)

                    m_entry: Dict[str, Any] = {"id": mid, "name": mname}
                    if ctx_len > 0:
                        m_entry["context_length"] = ctx_len
                        max_ctx = max(max_ctx, ctx_len)
                    if max_out > 0:
                        m_entry["max_completion_tokens"] = max_out
                    if in_mods:
                        m_entry["input_modalities"] = in_mods
                        for tok in in_mods:
                            if tok not in in_mods_union:
                                in_mods_union.append(tok)
                    if out_mods:
                        m_entry["output_modalities"] = out_mods
                        for tok in out_mods:
                            if tok not in out_mods_union:
                                out_mods_union.append(tok)
                    if price_str:
                        m_entry["pricing"] = price_str
                        if price_str not in card_prices:
                            card_prices.append(price_str)
                    if re.match(r"^\d{4}-\d{2}-\d{2}$", rdate):
                        m_entry["released_on"] = rdate

                    added_entries.append(m_entry)
                    diff_bit = f"id: {prov_id}/{mid}"
                    if price_str:
                        diff_bit += f" ({price_str})"
                    diff_lines.append(diff_bit)

                if added_entries:
                    sig = hashlib.sha256(
                        f"{prov_id}:{','.join(e['id'] for e in added_entries[:8])}".encode("utf-8")
                    ).hexdigest()[:8]
                    first_ref = str(
                        (models_dict.get(added_entries[0]["id"]) or {}).get("canonical_model_id")
                        or added_entries[0]["id"]
                    )
                    inferred = infer_provider(first_ref)
                    if inferred["slug"] in ("openrouter", "opensource"):
                        inferred = infer_provider(f"{prov_id}/{added_entries[0]['id']}")
                    card: Dict[str, Any] = {
                        "id": f"provider-discovery-{prov_id}-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "gateway-radar",
                        "gateway_name": prov_label,
                        "header": f"{prov_label.upper()} DISCOVERY · LIVE CATALOG",
                        "title": f"New Model on {prov_label}: {added_entries[0]['name']}",
                        "subtitle": f"Newly exposed model on {prov_label} (+{len(added_entries)} new)",
                        "build_label": f"{prov_label} Diff",
                        "build_transition": f"+{len(added_entries)} new model(s)",
                        "models": added_entries[:8],
                        "evidence": f"models.dev/api.json ({prov_id})",
                        "source_text": f"public {prov_label} model catalog definition.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"] if inferred["slug"] not in ("openrouter", "opensource") else prov_label.upper(),
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [
                            {"label": f"{prov_label} Catalog", "url": prov_url},
                            {"label": "models.dev API", "url": self.MODELS_DEV_CATALOG_URL},
                        ],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            f"models.dev/{prov_id}", last_iso, now_iso, diff_lines[:8]
                        ),
                    }
                    if last_iso:
                        card["prior_absent_at"] = last_iso
                    if max_ctx > 0:
                        card["context_length"] = max_ctx
                    if in_mods_union:
                        card["input_modalities"] = in_mods_union
                    if out_mods_union:
                        card["output_modalities"] = out_mods_union
                    if len(card_prices) == 1:
                        card["pricing"] = card_prices[0]
                    cards.append(card)

            merged_ids = sorted(prev_set | set(curr_ids))
            if not had_seed or merged_ids != prov_baselines.get(prov_id):
                prov_baselines[prov_id] = merged_ids
                changed = True

        baselines["mdev_provider_discoveries"] = prov_baselines
        baselines["mdev_provider_discoveries_last_checked"] = now_iso
        changed = True
        self._record_source_health("keyless-provider-catalogs", "ok")
        return cards, changed

    def _scan_public_gateways(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> tuple[List[Dict[str, Any]], bool]:
        cards: List[Dict[str, Any]] = []
        changed = False
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        prev_gw_checked = str(baselines.get("public_gateways_last_checked_at") or "").strip()

        # 1e (run first so mdev_recent_canonical is fresh): Keyless Together AI / OpenCode Go / Baseten / Fireworks / SiliconFlow
        kp_cards, kp_changed = self._scan_keyless_provider_discoveries(baselines, known_canon, now_dt=now_dt)
        cards.extend(kp_cards)
        if kp_changed:
            changed = True

        cutoff_7d = (now_dt - timedelta(days=7)).strftime("%Y-%m-%d")
        recent_canon = {
            str(k)
            for k, v in (baselines.get("mdev_recent_canonical") or {}).items()
            if str(v) >= cutoff_7d
        }
        effective_stale_canon = known_canon - recent_canon

        # Pre-fetch all 4 live gateway catalogs concurrently (~4x faster than sequential waterfall)
        gw_targets = (
            ("oz", self.OPENCODE_ZEN_URL, 12),
            ("vg", self.VERCEL_GATEWAY_URL, 15),
            ("di", self.DEEPINFRA_MODELS_URL, 12),
            ("ch", self.CHUTES_MODELS_URL, 12),
        )
        gw_results: Dict[str, Tuple[Any, Optional[Exception]]] = {}

        def _fetch_gw(item: Tuple[str, str, int]) -> Tuple[str, Any, Optional[Exception]]:
            gkey, gurl, gto = item
            try:
                return gkey, _http_get_json(gurl, timeout=gto, extra_headers={"User-Agent": "Mozilla/5.0"}), None
            except Exception as exc:
                return gkey, None, exc

        with ThreadPoolExecutor(max_workers=4) as gw_pool:
            for gkey, gdoc, gexc in gw_pool.map(_fetch_gw, gw_targets):
                gw_results[gkey] = (gdoc, gexc)

        def _unwrap_gw(gkey: str) -> Any:
            gdoc, gexc = gw_results[gkey]
            if gexc is not None:
                raise gexc
            return gdoc

        # 1a. OpenCode Zen Gateway (frequently hosts stealth anonymous codenames + day-0 frontier models)
        try:
            oz_doc = _unwrap_gw("oz")
            oz_rows = oz_doc.get("data", []) if isinstance(oz_doc, dict) else []
            if oz_rows:
                self._record_source_health("opencode-zen-gateway", "ok")
                curr_oz = sorted(
                    {
                        str(r.get("id", "")).strip()
                        for r in oz_rows
                        if isinstance(r, dict) and str(r.get("id", "")).strip() and str(r.get("id", "")).strip() != "test"
                    }
                )
                prev_oz = set(baselines.get("opencode_zen_models", []))
                added_oz = [
                    m for m in curr_oz
                    if m not in prev_oz and not is_legacy_model_id(m)
                ] if prev_oz else []
                if set(curr_oz) != prev_oz:
                    baselines["opencode_zen_models"] = curr_oz
                    changed = True
                if added_oz:
                    sig = hashlib.sha256(",".join(added_oz[:8]).encode("utf-8")).hexdigest()[:8]
                    inferred = infer_provider(added_oz[0])
                    oz_card: Dict[str, Any] = {
                        "id": f"opencode-zen-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "gateway-radar",
                        "gateway_name": "OpenCode Zen",
                        "header": "OPENCODE ZEN STEALTH & MODEL GATEWAY · LIVE DIFF",
                        "title": f"New Model on OpenCode Zen: {added_oz[0]}",
                        "subtitle": f"Newly exposed model / stealth codename in opencode.ai/zen/v1/models (+{len(added_oz)} new)",
                        "build_label": "Gateway Diff",
                        "build_transition": f"+{len(added_oz)} model(s) ({len(curr_oz)} active)",
                        "models": [{"id": m, "name": humanize_model_id(m)} for m in added_oz[:8]],
                        "evidence": "opencode.ai/zen/v1/models",
                        "source_text": "public OpenCode Zen /v1/models catalog.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"] if inferred["slug"] != "openrouter" else "OPENCODE ZEN",
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [{"label": "OpenCode Zen Models JSON", "url": self.OPENCODE_ZEN_URL}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "opencode.ai/zen/v1/models", prev_gw_checked, now_iso, [f"id: {m}" for m in added_oz[:8]]
                        ),
                    }
                    if prev_gw_checked:
                        oz_card["prior_absent_at"] = prev_gw_checked
                    cards.append(oz_card)
        except Exception as exc:
            self._record_source_health("opencode-zen-gateway", "failed", type(exc).__name__)
            print(f"[HighAlphaScanner] OpenCode Zen warning: {exc}")

        # 1b. Vercel AI Gateway (/v1/models) — extracts input/output/cached pricing, context_window, max_tokens & modalities
        try:
            vg_doc = _unwrap_gw("vg")
            vg_rows = vg_doc.get("data", []) if isinstance(vg_doc, dict) else []
            if vg_rows:
                self._record_source_health("vercel-ai-gateway", "ok")
                vg_by_id: Dict[str, Dict[str, Any]] = {}
                for r in vg_rows:
                    if isinstance(r, dict) and r.get("id"):
                        mid = str(r["id"]).strip()
                        vg_by_id[mid] = r
                curr_vg = sorted(vg_by_id.keys())
                prev_vg = set(baselines.get("vercel_gateway_models", []))
                prev_vg_canon = {_canonical_model_slug(x) for x in prev_vg}
                added_vg = [
                    m for m in curr_vg
                    if m not in prev_vg
                    and _canonical_model_slug(m) not in prev_vg_canon
                    and _canonical_model_slug(m) not in effective_stale_canon
                    and not is_legacy_model_id(m.split("/")[-1])
                ] if prev_vg else []
                if set(curr_vg) != prev_vg:
                    baselines["vercel_gateway_models"] = curr_vg
                    changed = True
                if added_vg:
                    vg_entries: List[Dict[str, Any]] = []
                    vg_prices: List[str] = []
                    vg_max_ctx = 0
                    vg_in_mods: List[str] = []
                    vg_out_mods: List[str] = []
                    vg_diff_lines: List[str] = []
                    for m in added_vg[:8]:
                        r = vg_by_id[m]
                        mname = str(r.get("name") or m).strip()
                        ctx_len = int(r.get("context_window") or r.get("context_length") or 0)
                        max_tok = int(r.get("max_tokens") or 0)
                        in_mods, out_mods = _extract_gateway_modalities(r)
                        price_str = _format_gateway_pricing(r.get("pricing"), per_million=False)
                        m_entry: Dict[str, Any] = {"id": m, "name": mname}
                        if ctx_len > 0:
                            m_entry["context_length"] = ctx_len
                            vg_max_ctx = max(vg_max_ctx, ctx_len)
                        if max_tok > 0:
                            m_entry["max_completion_tokens"] = max_tok
                        if in_mods:
                            m_entry["input_modalities"] = in_mods
                            for tok in in_mods:
                                if tok not in vg_in_mods:
                                    vg_in_mods.append(tok)
                        if out_mods:
                            m_entry["output_modalities"] = out_mods
                            for tok in out_mods:
                                if tok not in vg_out_mods:
                                    vg_out_mods.append(tok)
                        if price_str:
                            m_entry["pricing"] = price_str
                            if price_str not in vg_prices:
                                vg_prices.append(price_str)
                        vg_entries.append(m_entry)
                        vg_diff_lines.append(f"id: {m}")
                        if ctx_len > 0:
                            vg_diff_lines.append(f"  context_window: {ctx_len:,}")
                        if price_str:
                            vg_diff_lines.append(f"  pricing: {price_str}")

                    sig = hashlib.sha256(",".join(added_vg[:8]).encode("utf-8")).hexdigest()[:8]
                    inferred = infer_provider(added_vg[0])
                    first_name = str(vg_by_id[added_vg[0]].get("name") or added_vg[0]).strip()
                    vg_card: Dict[str, Any] = {
                        "id": f"vercel-gateway-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "gateway-radar",
                        "gateway_name": "Vercel AI Gateway",
                        "header": "VERCEL AI GATEWAY CATALOG DIFF · LIVE MODELS",
                        "title": f"New Model on Vercel AI Gateway: {first_name}",
                        "subtitle": f"Detected in ai-gateway.vercel.sh/v1/models (+{len(added_vg)} new)",
                        "build_label": "Gateway Diff",
                        "build_transition": f"+{len(added_vg)} new model(s)",
                        "models": vg_entries,
                        "evidence": "ai-gateway.vercel.sh/v1/models",
                        "source_text": "public Vercel AI Gateway /v1/models catalog.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"],
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [{"label": "Vercel AI Gateway Models", "url": self.VERCEL_GATEWAY_URL}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "ai-gateway.vercel.sh/v1/models", prev_gw_checked, now_iso, vg_diff_lines[:12]
                        ),
                    }
                    if prev_gw_checked:
                        vg_card["prior_absent_at"] = prev_gw_checked
                    if vg_max_ctx > 0:
                        vg_card["context_length"] = vg_max_ctx
                    if vg_in_mods:
                        vg_card["input_modalities"] = vg_in_mods
                    if vg_out_mods:
                        vg_card["output_modalities"] = vg_out_mods
                    if len(vg_prices) == 1:
                        vg_card["pricing"] = vg_prices[0]
                    cards.append(vg_card)
        except Exception as exc:
            self._record_source_health("vercel-ai-gateway", "failed", type(exc).__name__)
            print(f"[HighAlphaScanner] Vercel AI Gateway warning: {exc}")

        # 1c. DeepInfra Public OpenAI-Compatible Catalog (keyless day-0 open-weights & frontier drops)
        try:
            di_doc = _unwrap_gw("di")
            di_rows = di_doc.get("data", []) if isinstance(di_doc, dict) else []
            if len(di_rows) >= 20:
                self._record_source_health("deepinfra-gateway", "ok")
                di_meta: Dict[str, str] = {}
                for r in di_rows:
                    if isinstance(r, dict) and r.get("id"):
                        mid = str(r["id"]).strip()
                        if not re.search(r"(?:uncensored|abliterat|roleplay|nsfw)", mid, re.I):
                            di_meta[mid] = mid
                curr_di = sorted(di_meta.keys())
                prev_di = set(baselines.get("deepinfra_models", []))
                prev_di_canon = {_canonical_model_slug(x) for x in prev_di}
                added_di = [
                    m for m in curr_di
                    if m not in prev_di
                    and _canonical_model_slug(m) not in prev_di_canon
                    and _canonical_model_slug(m) not in effective_stale_canon
                    and not is_legacy_model_id(m.split("/")[-1])
                ] if prev_di else []
                if set(curr_di) != prev_di:
                    baselines["deepinfra_models"] = curr_di
                    changed = True
                if added_di:
                    sig = hashlib.sha256(",".join(added_di[:8]).encode("utf-8")).hexdigest()[:8]
                    inferred = infer_provider(added_di[0])
                    di_card: Dict[str, Any] = {
                        "id": f"deepinfra-gateway-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "gateway-radar",
                        "gateway_name": "DeepInfra",
                        "header": "DEEPINFRA LIVE CATALOG DIFF · PUBLIC MODELS",
                        "title": f"New Model on DeepInfra: {added_di[0]}",
                        "subtitle": f"Detected in api.deepinfra.com/v1/openai/models (+{len(added_di)} new)",
                        "build_label": "Gateway Diff",
                        "build_transition": f"+{len(added_di)} new model(s)",
                        "models": [{"id": m, "name": humanize_model_id(m.split("/")[-1])} for m in added_di[:8]],
                        "evidence": "api.deepinfra.com/v1/openai/models",
                        "source_text": "public DeepInfra /v1/openai/models catalog.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"],
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [{"label": "DeepInfra Models", "url": "https://deepinfra.com/models"}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "api.deepinfra.com/v1/openai/models", prev_gw_checked, now_iso, [f"id: {m}" for m in added_di[:8]]
                        ),
                    }
                    if prev_gw_checked:
                        di_card["prior_absent_at"] = prev_gw_checked
                    cards.append(di_card)
        except Exception as exc:
            self._record_source_health("deepinfra-gateway", "failed", type(exc).__name__)

        # 1d. Chutes Public OpenAI-Compatible Catalog (llm.chutes.ai/v1/models — keyless open-weight & TEE frontier drops)
        try:
            ch_doc = _unwrap_gw("ch")
            ch_rows = ch_doc.get("data", []) if isinstance(ch_doc, dict) else []
            if ch_rows:
                self._record_source_health("chutes-gateway", "ok")
                ch_by_id: Dict[str, Dict[str, Any]] = {}
                for r in ch_rows:
                    if isinstance(r, dict) and r.get("id"):
                        mid = str(r["id"]).strip()
                        if not re.search(r"(?:uncensored|abliterat|heretic|roleplay|nsfw)", mid, re.I):
                            ch_by_id[mid] = r
                curr_ch = sorted(ch_by_id.keys())
                has_ch_seed = "chutes_models" in baselines
                prev_ch = set(baselines.get("chutes_models", []))
                prev_ch_canon = {
                    _canonical_model_slug(re.sub(r"-tee$", "", x, flags=re.I)) for x in prev_ch
                } | {_canonical_model_slug(x) for x in prev_ch}
                added_ch: List[str] = []
                if has_ch_seed and prev_ch:
                    for m in curr_ch:
                        if m in prev_ch:
                            continue
                        base_no_tee = re.sub(r"-tee$", "", m, flags=re.I)
                        c_raw = _canonical_model_slug(m)
                        c_notee = _canonical_model_slug(base_no_tee)
                        if (
                            c_raw in prev_ch_canon
                            or c_notee in prev_ch_canon
                            or c_raw in effective_stale_canon
                            or c_notee in effective_stale_canon
                            or is_legacy_model_id(base_no_tee.split("/")[-1])
                        ):
                            continue
                        added_ch.append(m)
                if not has_ch_seed or set(curr_ch) != prev_ch:
                    baselines["chutes_models"] = sorted(prev_ch | set(curr_ch))
                    changed = True
                if added_ch:
                    ch_entries: List[Dict[str, Any]] = []
                    ch_prices: List[str] = []
                    ch_max_ctx = 0
                    ch_in_mods: List[str] = []
                    ch_out_mods: List[str] = []
                    ch_diff_lines: List[str] = []
                    for m in added_ch[:8]:
                        r = ch_by_id[m]
                        ctx_len = int(r.get("context_length") or r.get("max_model_len") or 0)
                        max_out = int(r.get("max_output_length") or r.get("max_tokens") or 0)
                        in_mods, out_mods = _extract_gateway_modalities(r)
                        price_str = _format_gateway_pricing(r.get("pricing") or r.get("price"), per_million=None)
                        m_entry: Dict[str, Any] = {
                            "id": m,
                            "name": humanize_model_id(m.split("/")[-1]),
                        }
                        if ctx_len > 0:
                            m_entry["context_length"] = ctx_len
                            ch_max_ctx = max(ch_max_ctx, ctx_len)
                        if max_out > 0:
                            m_entry["max_completion_tokens"] = max_out
                        if in_mods:
                            m_entry["input_modalities"] = in_mods
                            for tok in in_mods:
                                if tok not in ch_in_mods:
                                    ch_in_mods.append(tok)
                        if out_mods:
                            m_entry["output_modalities"] = out_mods
                            for tok in out_mods:
                                if tok not in ch_out_mods:
                                    ch_out_mods.append(tok)
                        if price_str:
                            m_entry["pricing"] = price_str
                            if price_str not in ch_prices:
                                ch_prices.append(price_str)
                        ch_entries.append(m_entry)
                        ch_diff_lines.append(f"id: {m}" + (f" ({price_str})" if price_str else ""))

                    sig = hashlib.sha256(",".join(added_ch[:8]).encode("utf-8")).hexdigest()[:8]
                    inferred = infer_provider(added_ch[0])
                    ch_card: Dict[str, Any] = {
                        "id": f"chutes-gateway-diff-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "gateway-radar",
                        "gateway_name": "Chutes",
                        "header": "CHUTES PUBLIC CATALOG DIFF · LIVE MODELS",
                        "title": f"New Model on Chutes: {added_ch[0]}",
                        "subtitle": f"Detected in llm.chutes.ai/v1/models (+{len(added_ch)} new)",
                        "build_label": "Gateway Diff",
                        "build_transition": f"+{len(added_ch)} new model(s)",
                        "models": ch_entries,
                        "evidence": "llm.chutes.ai/v1/models",
                        "source_text": "public Chutes /v1/models OpenAI-compatible catalog.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"] if inferred["slug"] != "openrouter" else "CHUTES",
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [
                            {"label": "Chutes Models API", "url": self.CHUTES_MODELS_URL},
                            {"label": "Chutes Hub", "url": "https://chutes.ai"},
                        ],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "llm.chutes.ai/v1/models", prev_gw_checked, now_iso, ch_diff_lines[:10]
                        ),
                    }
                    if prev_gw_checked:
                        ch_card["prior_absent_at"] = prev_gw_checked
                    if ch_max_ctx > 0:
                        ch_card["context_length"] = ch_max_ctx
                    if ch_in_mods:
                        ch_card["input_modalities"] = ch_in_mods
                    if ch_out_mods:
                        ch_card["output_modalities"] = ch_out_mods
                    if len(ch_prices) == 1:
                        ch_card["pricing"] = ch_prices[0]
                    cards.append(ch_card)
        except Exception as exc:
            self._record_source_health("chutes-gateway", "failed", type(exc).__name__)
            print(f"[HighAlphaScanner] Chutes gateway warning: {exc}")

        if cards or not prev_gw_checked:
            baselines["public_gateways_last_checked_at"] = now_iso
            changed = True

        return cards, changed

    def _fetch_modelscope_org_models(self, org: str, timeout: int = 8) -> List[Dict[str, Any]]:
        """Query Alibaba ModelScope Hub's public v1 models endpoint (matching official modelscope SDK list_models)."""
        hdrs = {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
            ),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        payload_bytes = json.dumps({"Path": org, "PageNumber": 1, "PageSize": 25}).encode("utf-8")
        doc: Any = None
        last_exc: Optional[Exception] = None
        for api_url in self.MODELSCOPE_API_ENDPOINTS:
            try:
                req = urllib.request.Request(api_url, data=payload_bytes, headers=hdrs, method="PUT")
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    doc = json.loads(_decode_http_body(resp).decode("utf-8", "ignore"))
                if isinstance(doc, dict) and (doc.get("Success") is not False):
                    break
            except Exception as exc:
                last_exc = exc
                try:
                    from curl_cffi import requests as cffi_requests  # type: ignore

                    c_resp = cffi_requests.put(api_url, data=payload_bytes, headers=hdrs, impersonate="chrome", timeout=timeout)
                    if c_resp.status_code < 400:
                        doc = c_resp.json()
                        if isinstance(doc, dict):
                            break
                except Exception:
                    pass
        if doc is None and last_exc is not None:
            raise last_exc

        if not isinstance(doc, dict):
            return []
        data_obj = doc.get("Data") if isinstance(doc.get("Data"), dict) else doc
        rows = data_obj.get("Models") if isinstance(data_obj, dict) else None
        if not isinstance(rows, list) and isinstance(data_obj, dict):
            rows = data_obj.get("models")
        if not isinstance(rows, list):
            rows = doc.get("data") if isinstance(doc.get("data"), list) else []
        out: List[Dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            owner = str(item.get("Path") or org).strip()
            name = str(item.get("Name") or item.get("name") or "").strip()
            if "/" in name and not item.get("Path"):
                owner, name = name.split("/", 1)
            if not name or owner.lower() != org.lower():
                continue
            out.append({"id": f"{owner}/{name}", "name": name, "raw": item})
        return out

    def _scan_modelscope_orgs(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitor premier open-weight labs on Alibaba ModelScope Hub (modelscope.cn).
        Seeds silently per organization on first run so existing repos never trigger rollout spam.
        """
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_iso = str(baselines.get("modelscope_last_checked_at") or "").strip()
        if last_iso:
            try:
                last_dt = datetime.fromisoformat(last_iso.replace("Z", "+00:00"))
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                if (now_dt - last_dt).total_seconds() < self.MODELSCOPE_POLL_SECONDS:
                    self._record_source_health("modelscope-hub", "ok", "cooldown")
                    return [], False
            except Exception:
                pass

        seen_by_org: Dict[str, List[str]] = {
            str(k): list(v)
            for k, v in (baselines.get("modelscope_seen_repos") or {}).items()
            if isinstance(v, list)
        }
        cards: List[Dict[str, Any]] = []
        changed = False
        orgs_ok = 0
        last_err = "unreachable"
        age_cutoff_ts = (now_dt - timedelta(days=self.MODELSCOPE_MAX_AGE_DAYS)).timestamp()

        # Fast-fail canary probe on first org before fanning out across all 15 orgs:
        # avoids 77s sequential WAF timeouts on datacenter egress IPs when Alibaba WAF blocks PUTs.
        fetched_by_org: Dict[str, List[Dict[str, Any]]] = {}
        canary_org = self.MODELSCOPE_ORGS[0][0]
        try:
            fetched_by_org[canary_org] = self._fetch_modelscope_org_models(canary_org)
            orgs_ok += 1
        except Exception as exc:
            last_err = type(exc).__name__
            baselines["modelscope_last_checked_at"] = now_iso
            self._record_source_health("modelscope-hub", "skipped", f"waf_egress ({last_err})")
            return [], True

        rest_orgs = [spec[0] for spec in self.MODELSCOPE_ORGS[1:]]
        if rest_orgs:
            def _ms_worker(o_name: str) -> Tuple[str, Optional[List[Dict[str, Any]]], Optional[str]]:
                try:
                    return o_name, self._fetch_modelscope_org_models(o_name), None
                except Exception as exc:
                    return o_name, None, type(exc).__name__

            with ThreadPoolExecutor(max_workers=5) as ms_pool:
                for o_name, o_items, o_err in ms_pool.map(_ms_worker, rest_orgs):
                    if o_err is None and o_items is not None:
                        fetched_by_org[o_name] = o_items
                        orgs_ok += 1
                    elif o_err:
                        last_err = o_err

        for org, label, slug, color in self.MODELSCOPE_ORGS:
            items = fetched_by_org.get(org)
            if not items:
                continue

            had_seed = org in seen_by_org
            seen_list = list(seen_by_org.get(org, []))
            seen_set = set(seen_list)
            seen_canon = {_canonical_model_slug(x) for x in seen_set}

            if had_seed:
                emitted = 0
                for entry in items:
                    repo_id = entry["id"]
                    short_name = entry["name"]
                    raw = entry["raw"]
                    if (
                        repo_id in seen_set
                        or self.MODELSCOPE_NOISE_RE.search(short_name)
                        or is_legacy_model_id(short_name)
                        or _canonical_model_slug(short_name) in seen_canon
                        or _canonical_model_slug(short_name) in known_canon
                    ):
                        continue

                    raw_ts = raw.get("CreatedTime") or raw.get("LastUpdatedTime") or 0
                    created_iso = ""
                    org_flip = False
                    try:
                        ts_val = float(raw_ts)
                        if ts_val > 1e12:
                            ts_val /= 1000.0
                        if ts_val > 0:
                            if ts_val < age_cutoff_ts:
                                seen_list.append(repo_id)
                                seen_set.add(repo_id)
                                continue
                            created_dt = datetime.fromtimestamp(ts_val, timezone.utc)
                            created_iso = created_dt.isoformat()
                            if (now_dt - created_dt).total_seconds() > 6 * 3600:
                                org_flip = True
                    except (TypeError, ValueError, OSError):
                        pass

                    tasks = raw.get("Tasks") if isinstance(raw.get("Tasks"), list) else []
                    task_name = (
                        str(tasks[0].get("Name") or "model")
                        if tasks and isinstance(tasks[0], dict)
                        else "model"
                    )
                    created_date = created_iso[:10] if created_iso else now_iso[:10]
                    ms_card: Dict[str, Any] = {
                        "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"modelscope-{repo_id}"),
                        "category": "open-source",
                        "scanner": "modelscope",
                        "header": f"MODELSCOPE NEW REPO · {label}",
                        "title": short_name.replace("-", " "),
                        "subtitle": f"Newly published public model repository on ModelScope ({org})",
                        "build_label": "ModelScope Repo",
                        "build_transition": f"Created {created_date} ({task_name})",
                        "models": [{"id": repo_id, "name": f"{short_name} ({task_name})"}],
                        "evidence": "modelscope.cn/api/v1/models",
                        "source_text": f"official {org} ModelScope Hub organization feed.",
                        "disclaimer_1": "Repository became publicly visible on ModelScope since the previous scan.",
                        "disclaimer_2": "Public open-weight model repository published by the organization.",
                        "provider_name": label,
                        "provider_slug": slug,
                        "accent_color": color,
                        "links": [
                            {"label": "ModelScope Repo", "url": f"https://modelscope.cn/models/{repo_id}"},
                            {"label": f"{org} ModelScope", "url": f"https://modelscope.cn/organization/{org}"},
                        ],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            f"modelscope.cn/organization/{org}",
                            last_iso,
                            now_iso,
                            [f"repo: {repo_id} ({task_name})"],
                        ),
                    }
                    if created_iso:
                        ms_card["created_at"] = created_iso
                    if last_iso:
                        ms_card["prior_absent_at"] = last_iso
                    if org_flip:
                        ms_card["org_listing_flip"] = True
                    cards.append(ms_card)
                    emitted += 1
                    seen_list.append(repo_id)
                    seen_set.add(repo_id)
                    seen_canon.add(_canonical_model_slug(short_name))
                    if emitted >= self.MODELSCOPE_MAX_CARDS_PER_ORG:
                        break

            for entry in items:
                rid = entry["id"]
                if rid not in seen_set:
                    seen_list.append(rid)
                    seen_set.add(rid)
            trimmed = seen_list[-self.MODELSCOPE_MAX_SEEN_PER_ORG:]
            if not had_seed or trimmed != seen_by_org.get(org):
                seen_by_org[org] = trimmed
                changed = True

        if orgs_ok > 0:
            baselines["modelscope_seen_repos"] = seen_by_org
            baselines["modelscope_last_checked_at"] = now_iso
            changed = True
            self._record_source_health("modelscope-hub", "ok")
        else:
            self._record_source_health("modelscope-hub", "failed", last_err)
        return cards, changed

    _GENERIC_TIER_STEMS = {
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
    _QUOTED_TIER_MODEL_RE = re.compile(
        rb'["\']([a-z][a-z0-9]{1,15}(?:-[a-z0-9]{1,8})?)-(minimal|low|medium|high|xhigh|max)["\']'
    )

    _PROSE_HARNESS_HINTS = (b"harness", b"unleash", b"without the flag", b"feature flag")

    def _extract_ide_blob_models(self, blob: bytes) -> Set[str]:
        found: Set[str] = set()
        segmented = self._IDE_RODATA_SPLIT_RE.sub(b"\n", blob)
        for m in self.IDE_BUNDLE_MODEL_RE.finditer(segmented):
            mid = m.group(0).decode("utf-8", "ignore").rstrip("._-")
            if mid in self.IDE_EXCLUDED_TOKENS or mid in EXCLUDED_EXACT or is_legacy_model_id(mid) or "persiste" in mid:
                continue
            # Ignore truncated Rust .rodata literals packed against backslashes and prose-only
            # harness / Unleash feature-flag references (e.g. `on the gpt-5p6-codex harness`).
            tail = segmented[m.end() : m.end() + 2]
            if tail.startswith(b"\\"):
                continue
            ctx = segmented[max(0, m.start() - 60) : min(len(segmented), m.end() + 80)].lower()
            if any(hint in ctx for hint in self._PROSE_HARNESS_HINTS):
                continue
            found.add(mid)

        # Zero-knowledge multi-tier codename discovery: any bare codename stem that appears as a
        # quoted string across >= 3 reasoning/effort tiers (minimal/low/medium/high/xhigh/max)
        tier_by_stem: Dict[str, Set[str]] = {}
        for stem_b, tier_b in self._QUOTED_TIER_MODEL_RE.findall(blob):
            stem = stem_b.decode("ascii", "ignore")
            tier = tier_b.decode("ascii", "ignore")
            stem_toks = stem.split("-")
            if stem in self._GENERIC_TIER_STEMS or stem_toks[0] in self._GENERIC_TIER_STEMS:
                continue
            tier_by_stem.setdefault(stem, set()).add(tier)
        for stem, tiers in tier_by_stem.items():
            if len(tiers) >= 3:
                for t in tiers:
                    found.add(f"{stem}-{t}")
        return found

    def _extract_tar_gz_ide_models(
        self, archive_url: str, timeout: int = 90, include_binaries: bool = False
    ) -> Set[str]:
        req = urllib.request.Request(
            archive_url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_bytes = resp.read()
        found: Set[str] = set()
        max_sz = 350_000_000 if include_binaries else 25_000_000
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size > max_sz:
                    continue
                is_text_bundle = member.name.endswith((".js", ".mjs", ".cjs", ".json"))
                is_cli_bin = include_binaries and (
                    member.name.endswith(("/devin", "bin/devin", "devin", "devin-cli"))
                    or "/bin/" in member.name
                    or member.size > 1_000_000
                )
                if not (is_text_bundle or is_cli_bin):
                    continue
                fobj = tf.extractfile(member)
                if not fobj:
                    continue
                blob = fobj.read()
                found.update(self._extract_ide_blob_models(blob))
        return found

    def _scan_ide_desktop_builds(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> tuple[List[Dict[str, Any]], bool]:
        cards: List[Dict[str, Any]] = []
        changed = False
        ide_cache: Dict[str, List[str]] = dict(baselines.get("ide_build_models", {}))
        ide_latest: Dict[str, str] = dict(baselines.get("ide_latest_versions", {}))

        # 2a. Cursor Official Linux REH Build
        seen_cursor_vers: Set[str] = set()
        for track, meta_url in self.CURSOR_TRACKS:
            try:
                meta = _http_get_json(meta_url, timeout=10, extra_headers={"User-Agent": "Mozilla/5.0"})
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "").strip()
                reh_url = str(meta.get("rehUrl") or "").strip()
                if not ver or not reh_url or ver in seen_cursor_vers:
                    continue
                seen_cursor_vers.add(ver)
                ckey = f"cursor@{ver}"
                if ckey in ide_cache:
                    curr_models = set(ide_cache[ckey])
                else:
                    curr_models = self._extract_tar_gz_ide_models(reh_url, timeout=60)
                    if not curr_models:
                        continue
                    ide_cache[ckey] = sorted(curr_models)
                    changed = True

                track_key = f"cursor-{track}"
                prev_ver = ide_latest.get(track_key)
                if prev_ver and prev_ver != ver and f"cursor@{prev_ver}" in ide_cache:
                    prev_models = set(ide_cache[f"cursor@{prev_ver}"])
                    raw_added = sorted(curr_models - prev_models)
                    added = [
                        m for m in raw_added
                        if _canonical_model_slug(m) not in known_canon
                    ]
                    if added:
                        inferred = infer_provider(added[0])
                        cards.append(
                            {
                                "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"cursor-build-{prev_ver}-{ver}"),
                                "category": "desktop-diff",
                                "scanner": "ide-build-diff",
                                "header": f"CURSOR IDE OFFICIAL BUILD DIFF · {inferred['name']}",
                                "title": f"Cursor {ver}: {infer_family_title(added)}",
                                "subtitle": f"Verified Cursor official build model table diff ({track} track)",
                                "build_label": "Cursor Build",
                                "build_transition": f"{prev_ver} -> {ver}",
                                "models": [{"id": m, "name": humanize_model_id(m)} for m in added[:8]],
                                "evidence": f"Cursor {ver} (vscode-reh-linux-x64.tar.gz)",
                                "source_text": "official Cursor Linux x64 release bundle.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": inferred["name"],
                                "provider_slug": inferred["slug"],
                                "accent_color": inferred["color"],
                                "links": [
                                    {"label": "Cursor Release API", "url": meta_url},
                                    {"label": "Cursor Changelog", "url": "https://cursor.com/changelog"},
                                ],
                                "detected_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                if ide_latest.get(track_key) != ver:
                    ide_latest[track_key] = ver
                    changed = True
            except Exception as exc:
                print(f"[HighAlphaScanner] Cursor {track} build note: {exc}")

        # 2b. Devin Desktop / Windsurf Stable & Next Linux Builds
        for track, ws_url in self.WINDSURF_TRACKS:
            try:
                meta = _http_get_json(ws_url, timeout=10, extra_headers={"User-Agent": "Mozilla/5.0"})
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("windsurfVersion") or meta.get("version") or "").strip()
                dl_url = str(meta.get("url") or "").strip()
                if not ver or not dl_url or not dl_url.endswith((".tar.gz", ".tgz")):
                    continue
                ckey = f"windsurf-{track}@{ver}"
                if ckey in ide_cache:
                    curr_models = set(ide_cache[ckey])
                else:
                    curr_models = self._extract_tar_gz_ide_models(dl_url, timeout=60)
                    if not curr_models:
                        continue
                    ide_cache[ckey] = sorted(curr_models)
                    changed = True

                track_key = f"windsurf-{track}"
                prev_ver = ide_latest.get(track_key)
                if prev_ver and prev_ver != ver and f"windsurf-{track}@{prev_ver}" in ide_cache:
                    prev_models = set(ide_cache[f"windsurf-{track}@{prev_ver}"])
                    raw_added = sorted(curr_models - prev_models)
                    added = [
                        m for m in raw_added
                        if _canonical_model_slug(m) not in known_canon
                    ]
                    if added:
                        inferred = infer_provider(added[0])
                        cards.append(
                            {
                                "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"windsurf-{track}-{prev_ver}-{ver}"),
                                "category": "desktop-diff",
                                "scanner": "ide-build-diff",
                                "header": f"DEVIN DESKTOP (WINDSURF {track.upper()}) BUILD DIFF · {inferred['name']}",
                                "title": f"Devin Desktop {ver}: {infer_family_title(added)}",
                                "subtitle": f"Verified Devin / Windsurf {track.title()} official build comparison",
                                "build_label": f"Devin {track.title()}",
                                "build_transition": f"{prev_ver} -> {ver}",
                                "models": [{"id": m, "name": humanize_model_id(m)} for m in added[:8]],
                                "evidence": f"Devin Desktop / Windsurf {track} ({ver})",
                                "source_text": f"official Devin Desktop (Windsurf {track}) Linux x64 release archive.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": inferred["name"],
                                "provider_slug": inferred["slug"],
                                "accent_color": inferred["color"],
                                "links": [{"label": "Update Feed JSON", "url": ws_url}],
                                "detected_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                if ide_latest.get(track_key) != ver:
                    ide_latest[track_key] = ver
                    changed = True
            except Exception as exc:
                print(f"[HighAlphaScanner] Devin/Windsurf {track} note (cloud-only if behind proxy): {exc}")

        # 2c. Devin CLI Official Linux Binary (`static.devin.ai/cli/{ver}/devin-{ver}-x86_64-unknown-linux.tar.gz`)
        try:
            cli_ver = ""
            cask_versions: List[str] = []
            try:
                cask_commits = _http_get_json(
                    "https://api.github.com/repos/Homebrew/homebrew-cask/commits?path=Casks/d/devin-cli.rb&per_page=5",
                    timeout=10,
                    extra_headers=self._gh_headers(),
                )
                if isinstance(cask_commits, list):
                    for cm in cask_commits:
                        msg = str(((cm.get("commit") or {}).get("message") or "")).splitlines()[0]
                        mv = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)\b", msg)
                        if mv and mv.group(1) not in cask_versions:
                            cask_versions.append(mv.group(1))
            except Exception:
                pass
            if cask_versions:
                cli_ver = cask_versions[0]
            if not cli_ver:
                try:
                    cli_meta = _http_get_json(self.DEVIN_CLI_MANIFEST_URL, timeout=10, extra_headers={"User-Agent": "Mozilla/5.0"})
                    if isinstance(cli_meta, dict):
                        cli_ver = str(cli_meta.get("version") or "").strip()
                except Exception:
                    pass
            if not cli_ver:
                cask_req = urllib.request.Request(self.DEVIN_CLI_CASK_URL, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(cask_req, timeout=10) as cresp:
                    cask_txt = cresp.read().decode("utf-8", errors="ignore")
                m_ver = re.search(r'version\s+"([0-9]+\.[0-9]+\.[0-9]+)"', cask_txt)
                if m_ver:
                    cli_ver = m_ver.group(1)

            if cli_ver:
                cli_url = f"https://static.devin.ai/cli/{cli_ver}/devin-{cli_ver}-x86_64-unknown-linux.tar.gz"
                ckey = f"devin-cli@{cli_ver}"
                if ckey in ide_cache:
                    curr_models = set(ide_cache[ckey])
                else:
                    curr_models = self._extract_tar_gz_ide_models(cli_url, timeout=90, include_binaries=True)
                    if curr_models:
                        ide_cache[ckey] = sorted(curr_models)
                        changed = True

                if curr_models:
                    track_key = "devin-cli"
                    fallback_prev = cask_versions[1] if len(cask_versions) >= 2 else "3000.11.234"
                    prev_ver = ide_latest.get(track_key) or fallback_prev
                    if prev_ver != cli_ver and f"devin-cli@{prev_ver}" not in ide_cache:
                        try:
                            prev_cli_url = f"https://static.devin.ai/cli/{prev_ver}/devin-{prev_ver}-x86_64-unknown-linux.tar.gz"
                            prev_cli_models = self._extract_tar_gz_ide_models(prev_cli_url, timeout=90, include_binaries=True)
                            if prev_cli_models:
                                ide_cache[f"devin-cli@{prev_ver}"] = sorted(prev_cli_models)
                                changed = True
                        except Exception:
                            pass
                    if prev_ver and prev_ver != cli_ver and f"devin-cli@{prev_ver}" in ide_cache:
                        prev_models = set(ide_cache[f"devin-cli@{prev_ver}"])
                        raw_added = sorted(curr_models - prev_models)
                        added = [
                            m for m in raw_added
                            if _canonical_model_slug(m) not in known_canon
                        ]
                        if added:
                            by_prov: Dict[str, List[str]] = {}
                            for m in added:
                                pslug = infer_provider(m)["slug"]
                                by_prov.setdefault(pslug, []).append(m)
                            for pslug, pmodels in by_prov.items():
                                inferred = infer_provider(pmodels[0])
                                cards.append(
                                    {
                                        "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"devin-cli-{prev_ver}-{cli_ver}-{pslug}"),
                                        "category": "desktop-diff",
                                        "scanner": "ide-build-diff",
                                        "header": f"DEVIN CLI OFFICIAL BINARY DIFF · {inferred['name']}",
                                        "title": f"Devin CLI {cli_ver}: {infer_family_title(pmodels)}",
                                        "subtitle": "Verified Devin CLI (bin/devin) compiled model table diff",
                                        "build_label": "Devin CLI",
                                        "build_transition": f"{prev_ver} -> {cli_ver}",
                                        "models": [{"id": m, "name": humanize_model_id(m)} for m in pmodels[:12]],
                                        "evidence": f"static.devin.ai/cli/{cli_ver} (bin/devin)",
                                        "source_text": "official Devin CLI Linux x64 binary release archive.",
                                        "disclaimer_1": "",
                                        "disclaimer_2": "",
                                        "provider_name": inferred["name"],
                                        "provider_slug": inferred["slug"],
                                        "accent_color": inferred["color"],
                                        "links": [{"label": "Devin CLI Manifest", "url": self.DEVIN_CLI_MANIFEST_URL}],
                                        "detected_at": datetime.now(timezone.utc).isoformat(),
                                    }
                                )
                    if ide_latest.get(track_key) != cli_ver:
                        ide_latest[track_key] = cli_ver
                        changed = True
        except Exception as exc:
            print(f"[HighAlphaScanner] Devin CLI note (cloud-only if behind proxy): {exc}")

        if changed:
            # Trim ide_cache to last 8 entries total so source_baselines.json remains compact
            trimmed_ide: Dict[str, List[str]] = {}
            by_prefix: Dict[str, List[str]] = {}
            for k in sorted(ide_cache.keys()):
                pfx = k.split("@", 1)[0]
                by_prefix.setdefault(pfx, []).append(k)
            for pfx, keys in by_prefix.items():
                for k in keys[-3:]:
                    trimmed_ide[k] = [m for m in ide_cache[k] if not re.search(r"\.[a-z]", m, re.I)]
            baselines["ide_build_models"] = trimmed_ide
            baselines["ide_latest_versions"] = ide_latest

        return cards, changed

    def _scan_copilot_cli_releases(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> tuple[List[Dict[str, Any]], bool]:
        cards: List[Dict[str, Any]] = []
        changed = False
        try:
            rels = _http_get_json(
                "https://api.github.com/repos/github/copilot-cli/releases?per_page=12",
                timeout=12,
                extra_headers=self._gh_headers(),
            )
            if not isinstance(rels, list) or not rels:
                return cards, changed
            seen_tags = set(baselines.get("copilot_cli_seen_tags", []))
            had_seed = len(seen_tags) > 0
            known_models = set(baselines.get("copilot_cli_release_models", []))

            for rel in reversed(rels):
                if not isinstance(rel, dict):
                    continue
                tag = str(rel.get("tag_name") or "").strip()
                if not tag or tag in seen_tags:
                    continue
                seen_tags.add(tag)
                changed = True
                blob = f"{rel.get('name') or ''}\n{rel.get('body') or ''}".encode("utf-8", "ignore")
                extracted = {m for m in extract_models_from_bytes(blob) if not is_legacy_model_id(m)}
                new_mids = sorted(
                    m for m in (extracted - known_models)
                    if _canonical_model_slug(m) not in known_canon
                )
                known_models.update(extracted)
                if had_seed and new_mids:
                    inferred = infer_provider(new_mids[0])
                    cards.append(
                        {
                            "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"copilot-cli-rel-{tag}"),
                            "category": "cli-sdk-diff",
                            "scanner": "docs-radar",
                            "header": f"GITHUB COPILOT CLI RELEASE DIFF · {inferred['name']}",
                            "title": f"GitHub Copilot CLI {tag}: {infer_family_title(new_mids)}",
                            "subtitle": "Newly referenced model identifier in github/copilot-cli release notes",
                            "build_label": "Copilot CLI",
                            "build_transition": tag,
                            "models": [{"id": m, "name": humanize_model_id(m)} for m in new_mids[:8]],
                            "evidence": f"github/copilot-cli releases ({tag})",
                            "source_text": "official GitHub Copilot CLI release feed.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": inferred["name"],
                            "provider_slug": inferred["slug"],
                            "accent_color": inferred["color"],
                            "links": [{"label": f"Release {tag}", "url": rel.get("html_url") or "https://github.com/github/copilot-cli/releases"}],
                            "detected_at": rel.get("published_at") or datetime.now(timezone.utc).isoformat(),
                        }
                    )
            if changed:
                baselines["copilot_cli_seen_tags"] = sorted(seen_tags)[-40:]
                baselines["copilot_cli_release_models"] = sorted(known_models)
        except Exception as exc:
            print(f"[HighAlphaScanner] Copilot CLI releases note: {exc}")
        return cards, changed

    @staticmethod
    def _hf_repo_public_since(repo_id: str, days: int) -> bool:
        """True when the HF repo (or a same-author variant like -Base/-Instruct) was created more than `days` ago."""
        cutoff = timedelta(days=days)
        now_utc = datetime.now(timezone.utc)

        def _is_older(created_str: str) -> bool:
            if not created_str:
                return False
            try:
                return (now_utc - datetime.fromisoformat(created_str.replace("Z", "+00:00"))) > cutoff
            except Exception:
                return False

        try:
            meta = _http_get_json(f"https://huggingface.co/api/models/{urllib.parse.quote(repo_id, safe='/')}", timeout=8)
            if isinstance(meta, dict) and _is_older(str(meta.get("createdAt") or "")):
                return True
        except Exception:
            pass

        if "/" not in repo_id:
            return False
        author, stem = repo_id.split("/", 1)
        stem_l = stem.strip().lower()
        if len(stem_l) < 4:
            return False
        try:
            url = (
                f"https://huggingface.co/api/models?author={urllib.parse.quote(author)}"
                f"&search={urllib.parse.quote(stem)}&limit=8"
            )
            rows = _http_get_json(url, timeout=8)
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    rid = str(row.get("id") or "")
                    if "/" not in rid:
                        continue
                    r_author, r_tail = rid.split("/", 1)
                    r_tail_l = r_tail.lower()
                    if r_author.lower() != author.lower():
                        continue
                    if (r_tail_l == stem_l or r_tail_l.startswith(stem_l + "-")) and _is_older(str(row.get("createdAt") or "")):
                        return True
        except Exception:
            pass
        return False

    def _scan_inference_engine_prs(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> tuple[List[Dict[str, Any]], bool]:
        cards: List[Dict[str, Any]] = []
        changed = False
        seen_prs: Dict[str, List[int]] = {
            k: list(v) for k, v in (baselines.get("engine_seen_prs") or {}).items()
        }
        seen_slugs: Set[str] = set(baselines.get("engine_seen_model_slugs", []))

        gh_hdrs = self._gh_headers()

        def _fetch_pr_repo(spec: Tuple[str, str]) -> Tuple[str, Any, Optional[Exception]]:
            r_name, _ = spec
            url = f"https://api.github.com/repos/{r_name}/pulls?state=all&sort=created&direction=desc&per_page=40"
            try:
                return r_name, _http_get_json(url, timeout=12, extra_headers=gh_hdrs), None
            except Exception as exc:
                return r_name, None, exc

        pr_docs: Dict[str, Tuple[Any, Optional[Exception]]] = {}
        with ThreadPoolExecutor(max_workers=4) as pr_pool:
            for r_name, r_doc, r_exc in pr_pool.map(_fetch_pr_repo, self.ENGINE_PR_REPOS):
                pr_docs[r_name] = (r_doc, r_exc)

        for repo, repo_label in self.ENGINE_PR_REPOS:
            try:
                prs, pr_exc = pr_docs.get(repo, (None, None))
                if pr_exc is not None:
                    raise pr_exc
                if not isinstance(prs, list) or not prs:
                    continue
                repo_seen = set(seen_prs.get(repo, []))
                had_repo_seed = len(repo_seen) > 0

                for pr in reversed(prs):
                    if not isinstance(pr, dict):
                        continue
                    num = int(pr.get("number") or 0)
                    if not num or num in repo_seen:
                        continue
                    repo_seen.add(num)
                    changed = True

                    title = str(pr.get("title") or "").strip()
                    body_head = str(pr.get("body") or "")[:1200]
                    combined = f"{title}\n{body_head}"

                    candidates: List[str] = []
                    for match in self.PR_HF_SLUG_RE.finditer(combined):
                        m = match.group(1)
                        if m.lower() == repo.lower():
                            continue
                        prefix = combined[max(0, match.start() - 24) : match.start()].lower()
                        is_hf_url = prefix.endswith(("huggingface.co/", "hf.co/"))
                        if prefix.endswith("/") and not is_hf_url:
                            continue
                        if not is_hf_url and combined[match.end() : match.end() + 1] == "/":
                            continue
                        tail = m.split("/")[-1]
                        if (
                            not is_legacy_model_id(tail)
                            and "_" not in tail
                            and not re.search(
                                r"(?:renderer|parser|tokenizer|processor|config|handler|loader|adapter|wrapper|runner|formatter|builder|factory|manager|helper|encoder|decoder|kernels?|attention|layer|block|module|plugin|backend|worker|planner|scheduler|registry|tests?|mock|spec|schema|mixin|pipeline|sampler|extractor|converter)$",
                                tail,
                                re.I,
                            )
                            and not tail.lower().endswith((
                                "-tokenizer", "-processor", "-config",
                                ".py", ".pyc", ".pyi", ".p", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
                                ".rs", ".go", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".cu", ".cuh",
                                ".java", ".kt", ".swift", ".rb", ".sh", ".bash", ".md", ".rst", ".txt",
                                ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".proto",
                                ".html", ".css", ".sql", ".lock", ".safetensors", ".bin", ".pt", ".pth", ".onnx",
                            ))
                        ):
                            candidates.append(m)
                    _code_class_suffix_re = re.compile(
                        r"(?:renderer|parser|tokenizer|processor|config|handler|loader|adapter|wrapper|"
                        r"runner|client|server|engine|cache|router|formatter|builder|factory|manager|"
                        r"helper|encoder|decoder|kernels?|attention|layer|block|module|plugin|backend|"
                        r"worker|planner|scheduler|registry|tests?|mock|spec|schema|mixin|pipeline|"
                        r"sampler|extractor|converter)$",
                        re.I,
                    )
                    for m in self.PR_UNRELEASED_ID_RE.findall(title):
                        m_clean = re.sub(r"\s+", "-", m.rstrip("."))
                        if (
                            m_clean
                            and not is_legacy_model_id(m_clean)
                            and "_" not in m_clean
                            and not _code_class_suffix_re.search(m_clean)
                        ):
                            candidates.append(m_clean)

                    if not candidates:
                        continue
                    # Require either an explicit model-onboarding PR title OR an explicit PR_UNRELEASED_ID_RE match in the title
                    if not (self.PR_ONBOARD_TITLE_RE.search(title) or self.PR_UNRELEASED_ID_RE.search(title)):
                        continue

                    fresh_hits: List[str] = []
                    _variant_suffixes = ("-base", "-instruct", "-chat", "-it", "-fp8", "-fp4", "-bf16", "-gguf", "-awq", "-gptq", "-think", "-thinking")
                    for c in candidates:
                        c_slug = _canonical_model_slug(c)
                        if not c_slug or c_slug in known_canon or c_slug in seen_slugs:
                            continue
                        if any((c_slug + sfx) in known_canon for sfx in _variant_suffixes):
                            seen_slugs.add(c_slug)
                            continue
                        seen_slugs.add(c_slug)
                        if "/" in c and self._hf_repo_public_since(c, days=30):
                            continue
                        fresh_hits.append(c)

                    if had_repo_seed and fresh_hits:
                        inferred = infer_provider(fresh_hits[0].split("/")[-1])
                        pr_state = str(pr.get("state") or "open").upper()
                        cards.append(
                            {
                                "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"engine-pr-{repo}-{num}"),
                                "category": "open-source",
                                "scanner": "engine-pr-leak",
                                "header": f"{repo_label.upper()} DAY-0 MODEL ONBOARDING ({pr_state})",
                                "title": f"{fresh_hits[0]} ({repo_label} #{num})",
                                "subtitle": title[:140],
                                "build_label": repo_label,
                                "build_transition": f"PR #{num} ({pr_state.lower()})",
                                "models": [{"id": h, "name": h.split("/")[-1]} for h in fresh_hits[:6]],
                                "evidence": f"{repo}/pull/{num}",
                                "source_text": f"public GitHub pull request #{num} on {repo}.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": inferred["name"] if inferred["slug"] != "openrouter" else repo_label.upper(),
                                "provider_slug": inferred["slug"] if inferred["slug"] != "openrouter" else "opensource",
                                "accent_color": inferred["color"],
                                "links": [{"label": f"{repo} PR #{num}", "url": pr.get("html_url") or f"https://github.com/{repo}/pull/{num}"}],
                                "detected_at": pr.get("created_at") or datetime.now(timezone.utc).isoformat(),
                            }
                        )

                seen_prs[repo] = sorted(repo_seen)[-200:]
            except Exception as exc:
                print(f"[HighAlphaScanner] Engine PR scan note ({repo}): {exc}")

        if changed:
            baselines["engine_seen_prs"] = seen_prs
            baselines["engine_seen_model_slugs"] = sorted(seen_slugs)[-400:]

        return cards, changed

    def _scan_live_provider_apis(
        self,
        baselines: Dict[str, Any],
        fast_only: bool = False,
    ) -> tuple[List[Dict[str, Any]], bool]:
        """
        RAGtrack-style direct polling of official provider /models endpoints for every
        API key configured in environment variables / GitHub Actions Secrets.
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        api_baselines: Dict[str, List[str]] = {
            k: list(v) for k, v in (baselines.get("live_provider_api_models") or {}).items()
        }
        api_current: Dict[str, List[str]] = {
            k: list(v) for k, v in (baselines.get("live_provider_api_current") or {}).items()
        }
        api_first_seen: Dict[str, str] = dict(baselines.get("live_provider_api_first_seen") or {})
        api_pulled_seen: Set[str] = set(baselines.get("live_provider_api_pulled") or [])
        api_last_checked: Dict[str, str] = dict(baselines.get("live_provider_api_last_checked") or {})
        api_backoff_until: Dict[str, str] = dict(baselines.get("live_provider_api_backoff_until") or {})
        prev_poll_at = str(baselines.get("live_api_last_poll_at") or "").strip()
        staging_pull_re = re.compile(
            r"(?:^rc-|[-_](?:vm|exp|alpha|beta|canary|preview|staging|test|dev|live)\b|(?:gpt-[56]|gemini-[45]|claude-.*-[56]|glm-5\.[3-9]|glm-6|minimax-m[45]|qwen[45]|grok-[45]))",
            re.IGNORECASE,
        )

        def _detect_transient_pulls(
            pkey: str,
            curr_ids: List[str],
            p_upper: str,
            p_slug: str,
            p_color: str,
            url: str,
            docs_url: str,
            prior_at: str = "",
        ) -> None:
            nonlocal changed
            prev_live = set(api_current.get(pkey, []))
            curr_set = set(curr_ids)
            if curr_set != prev_live:
                api_current[pkey] = sorted(curr_set)
                changed = True
            # Guard against partial/truncated error payloads causing false pull storms
            if not prev_live or len(curr_set) < max(3, len(prev_live) // 2):
                return
            pulled: List[str] = []
            for mid in sorted(prev_live - curr_set):
                pull_key = f"{pkey}:{mid}"
                if pull_key in api_pulled_seen or is_legacy_model_id(mid):
                    continue
                first_iso = api_first_seen.get(pull_key, "")
                recent_transient = False
                if first_iso:
                    try:
                        age_h = (now_dt - datetime.fromisoformat(first_iso.replace("Z", "+00:00"))).total_seconds() / 3600.0
                        recent_transient = age_h <= 72.0
                    except Exception:
                        recent_transient = False
                if recent_transient or staging_pull_re.search(mid):
                    pulled.append(mid)
                    api_pulled_seen.add(pull_key)
                    changed = True
            if pulled:
                sig = hashlib.sha256(f"pull:{pkey}:{','.join(pulled[:8])}".encode("utf-8")).hexdigest()[:8]
                ev_str = url.replace("https://", "").split("?")[0]
                card_p: Dict[str, Any] = {
                    "id": f"live-api-pull-{pkey}-{sig}",
                    "category": "cli-sdk-diff",
                    "scanner": "live-api-diff",
                    "header": f"PULLED FROM LIVE API · {p_upper}",
                    "title": f"Pulled {p_upper} Staging Model: {pulled[0]}",
                    "subtitle": f"Model vanished from live {url.split('?')[0]} response (transient staging ID)",
                    "build_label": "API Pull Diff",
                    "build_transition": f"-{len(pulled)} model(s) pulled",
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in pulled[:8]],
                    "evidence": ev_str,
                    "source_text": f"official {p_upper} live /models API endpoint.",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_upper,
                    "provider_slug": p_slug,
                    "accent_color": p_color,
                    "account_visible": True,
                    "pulled_from_api": True,
                    "is_removal": True,
                    "card_notes": ["Pulled from account-visible API (transient staging ID)"],
                    "links": [{"label": f"{p_upper} Models Docs", "url": docs_url}],
                    "detected_at": now_iso,
                    "evidence_diff": _format_evidence_diff(
                        ev_str,
                        prior_at,
                        now_iso,
                        added_lines=[],
                        removed_lines=[f"id: {m} (transient staging pull)" for m in pulled[:8]],
                    ),
                }
                if prior_at:
                    card_p["prior_absent_at"] = prior_at
                cards.append(card_p)

        # 5a. Google Gemini AI Studio: poll BOTH v1alpha/models AND v1beta/models
        gem_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
        if not gem_key:
            for ver in ("v1alpha", "v1beta"):
                self._record_source_health(f"gemini-{ver}", "disabled", "missing_credentials")
        if gem_key:
            gem_models: Dict[str, str] = {}
            gem_ctx: Dict[str, int] = {}
            gem_versions_ok = 0
            for ver in ("v1alpha", "v1beta"):
                try:
                    version_models: Dict[str, str] = {}
                    page_token = ""
                    page_tokens: Set[str] = set()
                    for _ in range(25):
                        g_url = f"https://generativelanguage.googleapis.com/{ver}/models?pageSize=200"
                        if page_token:
                            g_url += f"&pageToken={urllib.parse.quote(page_token)}"
                        g_doc = _http_get_json(g_url, timeout=12, extra_headers={"x-goog-api-key": gem_key})
                        if not isinstance(g_doc, dict) or not isinstance(g_doc.get("models"), list):
                            raise ValueError("Invalid Gemini models response")
                        for model in g_doc["models"]:
                            if isinstance(model, dict) and model.get("name"):
                                mid = str(model["name"]).removeprefix("models/").strip()
                                display = str(model.get("displayName") or mid).strip()
                                version_models[mid] = f"{display} ({ver})"
                                if model.get("inputTokenLimit"):
                                    try:
                                        gem_ctx[mid] = int(model["inputTokenLimit"])
                                    except (TypeError, ValueError):
                                        pass
                        page_token = str(g_doc.get("nextPageToken") or "").strip()
                        if not page_token:
                            break
                        if page_token in page_tokens:
                            raise ValueError("Repeated Gemini models page token")
                        page_tokens.add(page_token)
                    else:
                        raise ValueError("Incomplete Gemini models pagination")
                    gem_models.update(version_models)
                    gem_versions_ok += 1
                    self._record_source_health(f"gemini-{ver}", "ok")
                except Exception as exc:
                    self._record_source_health(f"gemini-{ver}", "failed", type(exc).__name__)
                    print(f"[HighAlphaScanner] Gemini {ver}/models warning: {type(exc).__name__}")
            if gem_models:
                prev_g = set(api_baselines.get("gemini", []))
                curr_g = sorted(prev_g | set(gem_models))
                added_g = sorted(m for m in gem_models if m not in prev_g and not is_legacy_model_id(m)) if prev_g else []
                if set(curr_g) != prev_g:
                    api_baselines["gemini"] = curr_g
                    changed = True
                for m in added_g:
                    api_first_seen.setdefault(f"gemini:{m}", now_iso)
                    changed = True
                # Only update live snapshot / check pulls when BOTH v1alpha and v1beta succeeded completely
                if gem_versions_ok == 2:
                    _detect_transient_pulls(
                        "gemini", sorted(gem_models.keys()), "GOOGLE", "google", "#eab308",
                        "https://generativelanguage.googleapis.com/v1beta/models",
                        "https://ai.google.dev/gemini-api/docs/models",
                        prior_at=prev_poll_at,
                    )
                if added_g:
                    sig = hashlib.sha256(",".join(added_g).encode("utf-8")).hexdigest()[:8]
                    first_ctx = gem_ctx.get(added_g[0], 0)
                    notes = ["Account-visible listing."]
                    if first_ctx > 0:
                        notes.append(f"Context: {first_ctx:,}")
                    card_g: Dict[str, Any] = {
                        "id": f"live-api-gemini-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "live-api-diff",
                        "header": "GEMINI LIVE API CATALOG DIFF · GOOGLE (v1alpha / v1beta)",
                        "title": f"New Gemini API Model: {added_g[0]}",
                        "subtitle": "Account-visible listing on generativelanguage.googleapis.com/{v1alpha,v1beta}/models",
                        "build_label": "Gemini Live API",
                        "build_transition": f"+{len(added_g)} new model(s)",
                        "models": [
                            {
                                "id": m,
                                "name": gem_models.get(m, m),
                                **({"context_length": gem_ctx[m]} if gem_ctx.get(m) else {}),
                            }
                            for m in added_g
                        ],
                        "evidence": "generativelanguage.googleapis.com/v1alpha/models",
                        "source_text": "official Google Gemini API live models endpoint.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": "GOOGLE",
                        "provider_slug": "google",
                        "accent_color": "#eab308",
                        "account_visible": True,
                        "card_notes": notes,
                        "links": [{"label": "Gemini Models Docs", "url": "https://ai.google.dev/gemini-api/docs/models"}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "generativelanguage.googleapis.com/v1alpha/models",
                            prev_poll_at,
                            now_iso,
                            added_lines=[f"id: {m}" for m in added_g[:8]],
                        ),
                    }
                    if prev_poll_at:
                        card_g["prior_absent_at"] = prev_poll_at
                    if first_ctx > 0:
                        card_g["context_length"] = first_ctx
                    cards.append(card_g)

        # 5b. OpenAI-compatible & Anthropic /v1/models endpoints (includes Z.ai, BigModel, DashScope/Qwen, NVIDIA, Fireworks, Cerebras)
        bearer_providers = [
            ("openai", "OPENAI_API_KEY", "https://api.openai.com/v1/models", "OPENAI", "openai", "#10b981", "https://platform.openai.com/docs/models", "bearer"),
            ("anthropic", "ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/models?limit=100", "ANTHROPIC", "anthropic", "#f97316", "https://docs.anthropic.com/en/docs/about-claude/models", "anthropic"),
            ("zai", "ZAI_API_KEY", "https://api.z.ai/api/paas/v4/models", "Z.AI", "zai", "#22e55e", "https://docs.z.ai/", "bearer"),
            ("bigmodel", "BIGMODEL_API_KEY", "https://open.bigmodel.cn/api/paas/v4/models", "Z.AI", "zai", "#22e55e", "https://docs.bigmodel.cn/", "bearer"),
            ("dashscope", "DASHSCOPE_API_KEY", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models", "ALIBABA QWEN", "qwen", "#3b82f6", "https://www.alibabacloud.com/help/en/model-studio/models", "bearer"),
            ("deepseek", "DEEPSEEK_API_KEY", "https://api.deepseek.com/models", "DEEPSEEK", "deepseek", "#06b6d4", "https://api-docs.deepseek.com/", "bearer"),
            ("mistral", "MISTRAL_API_KEY", "https://api.mistral.ai/v1/models", "MISTRAL AI", "mistral", "#f59e0b", "https://docs.mistral.ai/getting-started/models/", "bearer"),
            ("xai", "XAI_API_KEY", "https://api.x.ai/v1/models", "XAI", "xai", "#e2e8f0", "https://docs.x.ai/docs/models", "bearer"),
            ("moonshot", "MOONSHOT_API_KEY", "https://api.moonshot.ai/v1/models", "MOONSHOT · KIMI", "kimi", "#6366f1", "https://platform.moonshot.ai/docs", "bearer"),
            ("minimax", "MINIMAX_API_KEY", "https://api.minimax.io/v1/models", "MINIMAX", "minimax", "#f43f5e", "https://platform.minimax.io/", "bearer"),
            ("nvidia", "NVIDIA_API_KEY", "https://integrate.api.nvidia.com/v1/models", "NVIDIA", "nvidia", "#84cc16", "https://build.nvidia.com/", "bearer"),
            ("fireworks", "FIREWORKS_API_KEY", "https://api.fireworks.ai/inference/v1/models", "FIREWORKS", "opensource", "#f97316", "https://fireworks.ai/models", "bearer"),
            ("cerebras", "CEREBRAS_API_KEY", "https://api.cerebras.ai/v1/models", "CEREBRAS", "opensource", "#8b5cf6", "https://inference-docs.cerebras.ai/", "bearer"),
            ("together", "TOGETHER_API_KEY", "https://api.together.xyz/v1/models", "TOGETHER AI", "opensource", "#8b5cf6", "https://docs.together.ai/docs/serverless-models", "bearer"),
            ("groq", "GROQ_API_KEY", "https://api.groq.com/openai/v1/models", "GROQ", "opensource", "#f97316", "https://console.groq.com/docs/models", "bearer"),
            ("cohere", "COHERE_API_KEY", "https://api.cohere.com/v1/models", "COHERE", "cohere", "#34d399", "https://docs.cohere.com/docs/models", "bearer"),
            ("sambanova", "SAMBANOVA_API_KEY", "https://api.sambanova.ai/v1/models", "SAMBANOVA", "opensource", "#f97316", "https://docs.sambanova.ai/", "bearer"),
        ]

        # Pre-filter eligible live provider APIs and fan out HTTP /models polls concurrently
        eligible_providers: List[Tuple[str, str, str, str, str, str, str, str, str]] = []
        for pkey, env_name, url, p_upper, p_slug, p_color, docs_url, auth_kind in bearer_providers:
            api_key = (os.environ.get(env_name) or "").strip()
            if not api_key:
                continue
            if fast_only and pkey in self.SLOW_POLL_LIVE_API_PROVIDERS:
                self._record_source_health(f"live-api-{pkey}", "ok", "cooldown")
                continue
            backoff_iso = str(api_backoff_until.get(pkey) or "").strip()
            if backoff_iso:
                try:
                    b_dt = datetime.fromisoformat(backoff_iso.replace("Z", "+00:00"))
                    if b_dt.tzinfo is None:
                        b_dt = b_dt.replace(tzinfo=timezone.utc)
                    if now_dt < b_dt:
                        self._record_source_health(f"live-api-{pkey}", "ok", "rate_limit_cooldown")
                        continue
                except Exception:
                    pass
            min_gap = self.SLOW_POLL_LIVE_API_PROVIDERS.get(pkey, 0)
            last_p_iso = str(api_last_checked.get(pkey) or "").strip()
            if min_gap > 0 and last_p_iso:
                try:
                    lp_dt = datetime.fromisoformat(last_p_iso.replace("Z", "+00:00"))
                    if lp_dt.tzinfo is None:
                        lp_dt = lp_dt.replace(tzinfo=timezone.utc)
                    if (now_dt - lp_dt).total_seconds() < min_gap:
                        self._record_source_health(f"live-api-{pkey}", "ok", "cooldown")
                        continue
                except Exception:
                    pass
            eligible_providers.append((pkey, api_key, url, p_upper, p_slug, p_color, docs_url, auth_kind, last_p_iso or prev_poll_at))

        def _poll_bearer(spec: Tuple[str, str, str, str, str, str, str, str, str]) -> Tuple[str, Any, Optional[Exception]]:
            pkey, api_key, url, _, _, _, _, auth_kind, _ = spec
            hdrs = {"User-Agent": "ModelPulse-Tracker/2.0"}
            if auth_kind == "anthropic":
                hdrs["x-api-key"] = api_key
                hdrs["anthropic-version"] = "2023-06-01"
            else:
                hdrs["Authorization"] = f"Bearer {api_key}"
            try:
                return pkey, _http_get_json(url, timeout=12, extra_headers=hdrs), None
            except urllib.error.HTTPError as exc:
                if exc.code == 403:
                    try:
                        browser_hdrs = {k: v for k, v in hdrs.items() if k.lower() != "user-agent"}
                        return pkey, _http_get_json_browser(url, timeout=12, extra_headers=browser_hdrs), None
                    except Exception as browser_exc:
                        return pkey, None, browser_exc
                return pkey, None, exc
            except Exception as exc:
                return pkey, None, exc

        polled_docs: Dict[str, Tuple[Any, Optional[Exception]]] = {}
        if eligible_providers:
            with ThreadPoolExecutor(max_workers=min(8, len(eligible_providers))) as api_pool:
                for pkey, pdoc, pexc in api_pool.map(_poll_bearer, eligible_providers):
                    polled_docs[pkey] = (pdoc, pexc)

        for pkey, api_key, url, p_upper, p_slug, p_color, docs_url, auth_kind, prior_p_at in eligible_providers:
            try:
                doc, poll_exc = polled_docs[pkey]
                if poll_exc is not None:
                    raise poll_exc
                rows = (doc.get("data") or doc.get("models") or []) if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
                if not rows:
                    self._record_source_health(f"live-api-{pkey}", "failed", "empty_response")
                    continue
                id_map: Dict[str, str] = {}
                for r in rows:
                    if isinstance(r, dict) and (r.get("id") or r.get("name")):
                        mid = str(r.get("id") or r.get("name")).strip()
                        id_map[mid] = str(r.get("display_name") or r.get("name") or humanize_model_id(mid)).strip()
                if not id_map:
                    continue
                self._record_source_health(f"live-api-{pkey}", "ok")
                if pkey in api_backoff_until:
                    api_backoff_until.pop(pkey, None)
                    changed = True
                if pkey in self.SLOW_POLL_LIVE_API_PROVIDERS:
                    api_last_checked[pkey] = now_iso
                    changed = True
                curr_ids = sorted(id_map.keys())
                prev_ids = set(api_baselines.get(pkey, []))
                union_ids = sorted(prev_ids | set(curr_ids))
                added_ids = [m for m in curr_ids if m not in prev_ids and not is_legacy_model_id(m)] if prev_ids else []
                if set(union_ids) != prev_ids:
                    api_baselines[pkey] = union_ids
                    changed = True
                for m in added_ids:
                    api_first_seen.setdefault(f"{pkey}:{m}", now_iso)
                    changed = True
                _detect_transient_pulls(pkey, curr_ids, p_upper, p_slug, p_color, url, docs_url, prior_at=prior_p_at)
                if added_ids:
                    sig = hashlib.sha256(",".join(added_ids[:8]).encode("utf-8")).hexdigest()[:8]
                    ev_str = url.replace("https://", "").split("?")[0]
                    card_b: Dict[str, Any] = {
                        "id": f"live-api-{pkey}-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "live-api-diff",
                        "header": f"LIVE OFFICIAL API CATALOG DIFF · {p_upper}",
                        "title": f"New {p_upper} API Model: {added_ids[0]}",
                        "subtitle": f"Account-visible listing in live {url.split('?')[0]} response",
                        "build_label": "Live API Diff",
                        "build_transition": f"+{len(added_ids)} new model(s)",
                        "models": [{"id": m, "name": id_map.get(m, m)} for m in added_ids[:8]],
                        "evidence": ev_str,
                        "source_text": f"official {p_upper} live /models API endpoint.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": p_upper,
                        "provider_slug": p_slug,
                        "accent_color": p_color,
                        "account_visible": True,
                        "card_notes": ["Account-visible listing."],
                        "links": [{"label": f"{p_upper} Models Docs", "url": docs_url}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            ev_str,
                            prior_p_at,
                            now_iso,
                            added_lines=[f"id: {m}" for m in added_ids[:8]],
                        ),
                    }
                    if prior_p_at:
                        card_b["prior_absent_at"] = prior_p_at
                    cards.append(card_b)
            except Exception as exc:
                code = getattr(exc, "code", None)
                detail_tag = ""
                if code in (400, 401, 403):
                    try:
                        raw_err = ""
                        if getattr(exc, "fp", None) is not None and hasattr(exc, "read"):
                            raw_err = exc.read(512).decode("utf-8", "ignore")
                        hdr_str = str(getattr(exc, "headers", "") or "").lower()
                        low_err = raw_err.lower()
                        if "cf-mitigated" in hdr_str or "cloudflare" in low_err or "just a moment" in low_err or "error code: 1010" in low_err:
                            detail_tag = ":cloudflare"
                        elif raw_err.lstrip().startswith("{"):
                            err_obj = json.loads(raw_err)
                            err_val = err_obj.get("error")
                            err_code = str(
                                err_obj.get("code")
                                or (err_val.get("code") if isinstance(err_val, dict) else "")
                                or ""
                            ).strip()
                            err_msg = str(
                                err_val
                                if isinstance(err_val, str)
                                else (err_val.get("message") if isinstance(err_val, dict) else "")
                                or ""
                            ).strip().lower()
                            if err_code:
                                safe_code = re.sub(r"[^a-zA-Z0-9._-]+", "_", err_code)[:40]
                                if safe_code:
                                    detail_tag = f":{safe_code}"
                            elif "credit" in err_msg or "billing" in err_msg or "license" in err_msg:
                                detail_tag = ":no_credits"
                            elif "permission" in err_msg or "scope" in err_msg or "acl" in err_msg:
                                detail_tag = ":permission"
                    except Exception:
                        pass
                reason = f"{type(exc).__name__} (HTTP {code}{detail_tag})" if code else type(exc).__name__
                self._record_source_health(f"live-api-{pkey}", "failed", reason)
                print(f"[HighAlphaScanner] Live API poll warning ({pkey}): {reason}")
                if code == 429:
                    wait_s = 1800
                    hdr_obj = getattr(exc, "headers", None)
                    ra_raw = hdr_obj.get("Retry-After") if hdr_obj and hasattr(hdr_obj, "get") else None
                    if ra_raw is not None:
                        try:
                            wait_s = max(300, min(3600, int(float(str(ra_raw).strip()))))
                        except (TypeError, ValueError):
                            pass
                    api_backoff_until[pkey] = (now_dt + timedelta(seconds=wait_s)).isoformat()
                    api_last_checked[pkey] = now_iso
                    changed = True

        if changed:
            baselines["live_provider_api_models"] = api_baselines
            if api_current:
                baselines["live_provider_api_current"] = api_current
            if api_first_seen:
                baselines["live_provider_api_first_seen"] = api_first_seen
            if api_pulled_seen:
                baselines["live_provider_api_pulled"] = sorted(api_pulled_seen)[-500:]
            if api_last_checked:
                baselines["live_provider_api_last_checked"] = api_last_checked
            if api_backoff_until:
                baselines["live_provider_api_backoff_until"] = api_backoff_until
            else:
                baselines.pop("live_provider_api_backoff_until", None)
            if cards:
                baselines["live_api_last_poll_at"] = now_iso

        return cards, changed

    DESIGN_ARENA_REGISTRY_URL = "https://www.designarena.ai/api/registry"
    DESIGN_ARENA_PROVIDER_MAP: Dict[str, Tuple[str, str, str]] = {
        "google": ("GOOGLE", "google", "#eab308"),
        "openai": ("OPENAI", "openai", "#10b981"),
        "anthropic": ("ANTHROPIC", "anthropic", "#f97316"),
        "xai": ("XAI", "xai", "#e2e8f0"),
        "meta": ("META", "meta", "#3b82f6"),
        "deepseek": ("DEEPSEEK", "deepseek", "#38bdf8"),
        "mistral": ("MISTRAL", "mistral", "#fa520f"),
        "mistralai": ("MISTRAL", "mistral", "#fa520f"),
        "alibaba": ("QWEN", "qwen", "#3b82f6"),
        "qwen": ("QWEN", "qwen", "#3b82f6"),
        "moonshot": ("MOONSHOT", "kimi", "#6366f1"),
        "moonshotai": ("MOONSHOT", "kimi", "#6366f1"),
        "kimi": ("MOONSHOT", "kimi", "#6366f1"),
        "zhipu": ("Z.AI", "zai", "#22e55e"),
        "zai": ("Z.AI", "zai", "#22e55e"),
        "z-ai": ("Z.AI", "zai", "#22e55e"),
        "minimax": ("MINIMAX", "minimax", "#f43f5e"),
        "nvidia": ("NVIDIA", "nvidia", "#84cc16"),
        "microsoft": ("MICROSOFT", "microsoft", "#38bdf8"),
        "amazon": ("AMAZON", "amazon", "#f59e0b"),
        "aws": ("AMAZON", "amazon", "#f59e0b"),
        "cohere": ("COHERE", "cohere", "#34d399"),
        "perplexity": ("PERPLEXITY", "perplexity", "#38bdf8"),
    }

    def _scan_design_arena(
        self,
        baselines: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Fast-lane poll of Design Arena's public /api/registry JSON (no API key required).
        Detects BOTH newly added stealth codenames / models AND codename -> real model reveals
        (e.g., `arbela` -> `MiniMax-M4`).
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            doc = _http_get_json(
                self.DESIGN_ARENA_REGISTRY_URL,
                timeout=12,
                extra_headers={"User-Agent": "ModelPulse-Tracker/2.0", "Accept": "application/json"},
            )
            models_map = doc.get("models") if isinstance(doc, dict) else None
            if not isinstance(models_map, dict) or len(models_map) < 20:
                self._record_source_health("design-arena", "failed", "unexpected_payload")
                return cards, False
            providers_map = doc.get("providers") if isinstance(doc.get("providers"), dict) else {}
        except Exception as exc:
            code = getattr(exc, "code", None)
            reason = f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__
            self._record_source_health("design-arena", "failed", reason)
            print(f"[HighAlphaScanner] Design Arena registry warning: {reason}")
            return cards, False

        prev_raw = baselines.get("design_arena_models")
        prev_models: Dict[str, Dict[str, Any]] = {
            str(k): dict(v) for k, v in prev_raw.items() if isinstance(v, dict)
        } if isinstance(prev_raw, dict) else {}
        is_bootstrap = len(prev_models) == 0

        curr_model_ids_lower: Set[str] = {
            str(e.get("id") or k).strip().lower()
            for k, e in models_map.items()
            if isinstance(e, dict) and str(e.get("id") or k).strip()
        }
        if not is_bootstrap:
            active_anchors = set(
                sorted(str(k).lower() for k, v in prev_models.items() if v.get("active", True))[:20]
            )
            ok_ctrl, ctrl_reason = verify_positive_control(
                curr_model_ids_lower,
                active_anchors,
                min_ratio=0.5,
            )
            if not ok_ctrl:
                self._record_source_health("design-arena", "blind", ctrl_reason)
                return cards, False

        self._record_source_health("design-arena", "ok")

        def _norm_key(s: str) -> str:
            return re.sub(r"[^a-z0-9]+", "", (s or "").lower())

        def _resolve_provider(raw_prov: str, display_name: str, mid: str, logo_name: str = "") -> Tuple[str, str, str]:
            pk = (raw_prov or "").strip().lower()
            if pk in self.DESIGN_ARENA_PROVIDER_MAP:
                return self.DESIGN_ARENA_PROVIDER_MAP[pk]
            disp_low = (display_name or "").strip().lower()
            if disp_low in self.DESIGN_ARENA_PROVIDER_MAP:
                return self.DESIGN_ARENA_PROVIDER_MAP[disp_low]
            logo_stem = pathlib.Path(logo_name).stem.strip().lower() if logo_name else ""
            if logo_stem in self.DESIGN_ARENA_PROVIDER_MAP:
                return self.DESIGN_ARENA_PROVIDER_MAP[logo_stem]
            for probe in (display_name, mid):
                if not probe:
                    continue
                inf = infer_provider(probe)
                if inf.get("slug") not in ("", "unknown", "opensource", "openrouter", "modelsdev"):
                    return inf["name"].upper(), inf["slug"], inf["color"]
            p_entry = providers_map.get(raw_prov) or providers_map.get(pk) or {}
            p_disp = str(p_entry.get("displayName") or raw_prov or "").strip()
            if p_disp and p_disp.lower() not in ("unknown", "anonymous", "other", "none"):
                return p_disp.upper(), "opensource", "#34d399"
            return "DESIGN ARENA", "opensource", "#34d399"

        anon_tokens = {"", "anonymous", "unknown", "stealth", "hidden", "tbd"}
        next_models: Dict[str, Dict[str, Any]] = dict(prev_models)
        newly_added_model_cards: List[Dict[str, Any]] = []

        for mid_raw, entry in models_map.items():
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("id") or mid_raw).strip()
            if not mid:
                continue
            display_name = str(entry.get("displayName") or mid).strip()
            provider_raw = str(entry.get("provider") or "").strip().lower()
            active = bool(entry.get("active", True))
            open_source = bool(entry.get("openSource", False))
            input_mods = [
                str(x).lower().strip()
                for x in (entry.get("inputModalities") or [])
                if str(x).strip()
            ]
            arenas_obj = entry.get("arenas") if isinstance(entry.get("arenas"), dict) else {}
            arena_cats: List[str] = []
            for grp in ("models", "agents"):
                for a in (arenas_obj.get(grp) or []):
                    tok = str(a).strip()
                    if tok and tok not in arena_cats:
                        arena_cats.append(tok)

            curr_rec = {
                "display_name": display_name,
                "provider": provider_raw,
                "active": active,
            }
            prev_rec = prev_models.get(mid)
            if prev_rec != curr_rec:
                next_models[mid] = curr_rec
                changed = True

            if is_bootstrap:
                continue

            norm_id = _norm_key(mid)
            norm_disp = _norm_key(display_name)
            is_codename_alias = bool(display_name and norm_disp and norm_disp != norm_id and display_name.lower() not in anon_tokens)
            shown_id = f"{mid} ({display_name})" if is_codename_alias else (display_name or mid)
            prov_upper, prov_slug, prov_color = _resolve_provider(provider_raw, display_name, mid)

            if prev_rec is None:
                # Ignore inactive legacy models backfilled into Design Arena archive
                if not active and (is_legacy_model_id(mid) or is_legacy_model_id(display_name)):
                    continue
                if is_legacy_model_id(mid) and is_legacy_model_id(display_name):
                    continue
                sig = hashlib.sha256(f"new:{mid}".encode("utf-8")).hexdigest()[:8]
                notes = ["Arena: Design Arena"]
                if arena_cats:
                    notes.append("Categories: " + ", ".join(arena_cats[:4]))
                card_d: Dict[str, Any] = {
                    "id": f"design-arena-{sig}",
                    "category": "open-source" if open_source else "cli-sdk-diff",
                    "scanner": "design-arena",
                    "header": f"DESIGN ARENA LIVE REGISTRY · {prov_upper}",
                    "title": f"Design Arena Model: {shown_id}",
                    "subtitle": "Newly added model in live Design Arena /api/registry",
                    "build_label": "Design Arena",
                    "build_transition": mid,
                    "models": [
                        {
                            "id": shown_id,
                            "name": display_name or mid,
                            **({"org": provider_raw} if provider_raw and provider_raw not in anon_tokens else {}),
                            **({"input_modalities": input_mods} if input_mods else {}),
                        }
                    ],
                    "evidence": "designarena.ai/api/registry",
                    "source_text": "official Design Arena live /api/registry JSON.",
                    "disclaimer_1": "Stealth and pre-release models frequently appear in Design Arena before public announcements.",
                    "disclaimer_2": "",
                    "provider_name": prov_upper,
                    "provider_slug": prov_slug,
                    "accent_color": prov_color,
                    "card_notes": notes,
                    "links": [
                        {"label": "Design Arena Leaderboard", "url": "https://www.designarena.ai/leaderboard"},
                        {"label": "Design Arena Registry", "url": self.DESIGN_ARENA_REGISTRY_URL},
                    ],
                    "detected_at": now_iso,
                }
                if input_mods:
                    card_d["input_modalities"] = input_mods
                if is_codename_alias:
                    card_d["codenames"] = [mid.lower()]
                cards.append(card_d)
                newly_added_model_cards.append(card_d)
            else:
                # Detect stealth codename -> revealed model name (e.g., arbela -> MiniMax-M4)
                prev_disp = str(prev_rec.get("display_name") or "").strip()
                prev_norm = _norm_key(prev_disp)
                was_stealth = prev_disp.lower() in anon_tokens or prev_norm == norm_id
                now_revealed = bool(norm_disp and norm_disp != norm_id and norm_disp != prev_norm and display_name.lower() not in anon_tokens)
                if was_stealth and now_revealed and not is_legacy_model_id(display_name):
                    sig = hashlib.sha256(f"reveal:{mid}:{display_name}".encode("utf-8")).hexdigest()[:8]
                    notes = [f"Arena: Design Arena · Revealed from {prev_disp or mid}"]
                    card_r: Dict[str, Any] = {
                        "id": f"design-arena-reveal-{sig}",
                        "category": "open-source" if open_source else "cli-sdk-diff",
                        "scanner": "design-arena",
                        "header": f"DESIGN ARENA CODENAME REVEAL · {prov_upper}",
                        "title": f"{mid} ({display_name})",
                        "subtitle": f"Design Arena stealth codename `{mid}` revealed as `{display_name}`",
                        "build_label": "Design Arena",
                        "build_transition": f"{prev_disp or mid} -> {display_name}",
                        "models": [
                            {
                                "id": f"{mid} ({display_name})",
                                "name": display_name,
                                **({"org": provider_raw} if provider_raw and provider_raw not in anon_tokens else {}),
                                **({"input_modalities": input_mods} if input_mods else {}),
                            }
                        ],
                        "evidence": "designarena.ai/api/registry",
                        "source_text": "official Design Arena live /api/registry JSON.",
                        "disclaimer_1": "Design Arena updated a previously stealth codename entry to its revealed model name.",
                        "disclaimer_2": "",
                        "provider_name": prov_upper,
                        "provider_slug": prov_slug,
                        "accent_color": prov_color,
                        "codenames": [mid.lower()],
                        "card_notes": notes,
                        "links": [
                            {"label": "Design Arena Leaderboard", "url": "https://www.designarena.ai/leaderboard"},
                            {"label": "Design Arena Registry", "url": self.DESIGN_ARENA_REGISTRY_URL},
                        ],
                        "detected_at": now_iso,
                    }
                    if input_mods:
                        card_r["input_modalities"] = input_mods
                    cards.append(card_r)

        if changed:
            baselines["design_arena_models"] = next_models

        providers_by_lower: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for pk_raw, pval in providers_map.items():
            if not isinstance(pval, dict):
                continue
            pk_clean = str(pk_raw).strip()
            if pk_clean:
                providers_by_lower[pk_clean.lower()] = (pk_clean, pval)

        curr_private_slots: Dict[str, Dict[str, Any]] = {}
        for pk_low, (pk_clean, pval) in providers_by_lower.items():
            logo = str(pval.get("logoName") or "").strip()
            if "private" in logo.lower():
                curr_private_slots[pk_low] = {
                    "id": pk_clean,
                    "display_name": str(pval.get("displayName") or pk_clean).strip(),
                    "logo": logo,
                    "website": str(pval.get("website") or "").strip(),
                }

        model_provider_keys: Set[str] = {
            str(e.get("provider") or "").strip().lower()
            for e in models_map.values()
            if isinstance(e, dict) and str(e.get("provider") or "").strip()
        }
        prev_slots_raw = baselines.get("design_arena_private_slots")
        prev_slots: Dict[str, Dict[str, Any]] = {
            str(k).strip().lower(): dict(v)
            for k, v in prev_slots_raw.items()
            if isinstance(v, dict)
        } if isinstance(prev_slots_raw, dict) else {}
        is_slots_bootstrap = len(prev_slots) == 0

        if is_slots_bootstrap:
            if curr_private_slots:
                baselines["design_arena_private_slots"] = curr_private_slots
                changed = True
        elif curr_private_slots or providers_by_lower:
            added_slugs = sorted(
                s for s in curr_private_slots
                if s not in prev_slots
                and s not in curr_model_ids_lower
                and s not in model_provider_keys
                and not is_legacy_model_id(s)
            )
            if added_slugs:
                added_recs = [curr_private_slots[s] for s in added_slugs]
                date_hints: List[str] = []
                for rec in added_recs:
                    m_date = re.search(r"-(\d{2})(\d{2})$", str(rec["id"]))
                    if m_date:
                        mm, dd = int(m_date.group(1)), int(m_date.group(2))
                        if 1 <= mm <= 12 and 1 <= dd <= 31:
                            date_hints.append(f"Date hint ({rec['id']}): {mm:02d}-{dd:02d}")
                slot_sig = hashlib.sha256(",".join(added_slugs).encode("utf-8")).hexdigest()[:8]
                slot_notes = ["Arena: Design Arena · private.png slot"] + date_hints[:4]
                cards.append(
                    {
                        "id": f"design-arena-slot-{slot_sig}",
                        "category": "leak",
                        "scanner": "design-arena",
                        "card_headline": (
                            "New Design Arena Stealth Slot"
                            if len(added_recs) == 1
                            else "New Design Arena Stealth Slots"
                        ),
                        "header": "DESIGN ARENA STEALTH SLOT · ANONYMOUS",
                        "title": f"Design Arena Stealth Slot: {', '.join(r['display_name'] for r in added_recs[:4])}",
                        "subtitle": "New private.png provider slot staged in Design Arena /api/registry ahead of model listing.",
                        "models": [{"id": r["id"], "name": r["display_name"]} for r in added_recs[:8]],
                        "codenames": added_slugs[:8],
                        "card_notes": slot_notes,
                        "evidence": "designarena.ai/api/registry",
                        "source_text": "official Design Arena live /api/registry JSON.",
                        "disclaimer_1": "Stealth provider slots with private.png frequently precede model listings on Design Arena.",
                        "disclaimer_2": "",
                        "provider_name": "DESIGN ARENA",
                        "provider_slug": "opensource",
                        "accent_color": "#34d399",
                        "links": [
                            {"label": "Design Arena Leaderboard", "url": "https://www.designarena.ai/leaderboard"},
                            {"label": "Design Arena Registry", "url": self.DESIGN_ARENA_REGISTRY_URL},
                        ],
                        "detected_at": now_iso,
                    }
                )

            removed_slugs = sorted(s for s in prev_slots if s not in curr_private_slots)
            deleted_slots: List[str] = []
            for slug in removed_slugs:
                prev_rec_slot = prev_slots[slug]
                prev_id = str(prev_rec_slot.get("id") or slug)
                if slug in providers_by_lower:
                    _, new_prov = providers_by_lower[slug]
                    new_logo = str(new_prov.get("logoName") or "").strip()
                    if "private" not in new_logo.lower():
                        new_disp = str(new_prov.get("displayName") or prev_id).strip()
                        prov_upper, prov_slug, prov_color = _resolve_provider(slug, new_disp, prev_id, new_logo)
                        rsig = hashlib.sha256(f"slot-reveal:{slug}:{new_disp}".encode("utf-8")).hexdigest()[:8]
                        cards.append(
                            {
                                "id": f"design-arena-slot-reveal-{rsig}",
                                "category": "leak",
                                "scanner": "design-arena",
                                "header": f"DESIGN ARENA SLOT REVEAL · {prov_upper}",
                                "title": f"{prev_id} ({new_disp})",
                                "subtitle": f"Design Arena private.png slot `{prev_id}` switched to `{new_disp}` ({new_logo or 'logo revealed'}).",
                                "build_label": "Design Arena",
                                "build_transition": f"{prev_id} -> {new_disp}",
                                "models": [{"id": f"{prev_id} ({new_disp})", "name": new_disp}],
                                "codenames": [slug],
                                "card_notes": [
                                    f"Arena: Design Arena · Slot revealed from {prev_id} (logo: {new_logo or 'updated'})"
                                ],
                                "evidence": "designarena.ai/api/registry",
                                "source_text": "official Design Arena live /api/registry JSON.",
                                "disclaimer_1": "Design Arena updated a previously private.png stealth provider slot to an identified lab logo.",
                                "disclaimer_2": "",
                                "provider_name": prov_upper,
                                "provider_slug": prov_slug,
                                "accent_color": prov_color,
                                "links": [
                                    {"label": "Design Arena Leaderboard", "url": "https://www.designarena.ai/leaderboard"},
                                    {"label": "Design Arena Registry", "url": self.DESIGN_ARENA_REGISTRY_URL},
                                ],
                                "detected_at": now_iso,
                            }
                        )
                else:
                    deleted_slots.append(slug)

            if deleted_slots and newly_added_model_cards:
                corr_note = f"Correlated removed stealth slot(s): {', '.join(deleted_slots[:4])}"
                for mc in newly_added_model_cards:
                    notes = list(mc.get("card_notes") or [])
                    if corr_note not in notes:
                        notes.append(corr_note)
                    mc["card_notes"] = notes
                    mc["codenames"] = sorted(set(mc.get("codenames") or []) | set(deleted_slots[:4]))

            if curr_private_slots != prev_slots:
                baselines["design_arena_private_slots"] = curr_private_slots
                changed = True

        return cards, changed

    ARTIFICIAL_ANALYSIS_URLS = (
        "https://artificialanalysis.ai/api/v2/data/llms/models",
        "https://artificialanalysis.ai/api/v2/language/models",
    )
    ARTIFICIAL_ANALYSIS_POLL_SECONDS = 1800  # 30-min cooldown (~48 req/day, <5% of 1,000/day free quota)

    def _scan_artificial_analysis(
        self,
        baselines: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Polls Artificial Analysis API v2 (free `ARTIFICIAL_ANALYSIS_API_KEY`, <=1,000 req/day)
        to track the Intelligence Index Top 20 leaderboard and fire a Top-20 card whenever a
        new model enters the Top 20 (with exact scores, competition ties, and rank deltas).
        """
        cards: List[Dict[str, Any]] = []
        api_key = (os.environ.get("ARTIFICIAL_ANALYSIS_API_KEY") or "").strip()
        if not api_key:
            self._record_source_health("artificial-analysis", "disabled", "missing_credentials")
            return cards, False

        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(baselines.get("aa_last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.ARTIFICIAL_ANALYSIS_POLL_SECONDS:
                    self._record_source_health("artificial-analysis", "ok")
                    return cards, False
            except Exception:
                pass

        hdrs = {
            "x-api-key": api_key,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
        }
        all_rows: List[Dict[str, Any]] = []
        idx_ver_raw: Any = None
        last_err: Optional[Exception] = None

        for base_url in self.ARTIFICIAL_ANALYSIS_URLS:
            fetched: List[Dict[str, Any]] = []
            try:
                page = 1
                for _ in range(10):
                    url = f"{base_url}?page={page}&page_size=100" if "language/models" in base_url else base_url
                    try:
                        doc = _http_get_json(url, timeout=15, extra_headers=hdrs)
                    except Exception as exc:
                        if getattr(exc, "code", None) == 403:
                            try:
                                doc = _http_get_json_browser(url, timeout=15, extra_headers=hdrs)
                            except ImportError:
                                raise exc
                        else:
                            raise
                    if not isinstance(doc, dict):
                        raise ValueError("Invalid Artificial Analysis payload")
                    if idx_ver_raw is None and doc.get("intelligence_index_version") is not None:
                        idx_ver_raw = doc.get("intelligence_index_version")
                    rows = doc.get("data")
                    if not isinstance(rows, list):
                        raise ValueError("Missing data array in Artificial Analysis response")
                    fetched.extend(r for r in rows if isinstance(r, dict))
                    pag = doc.get("pagination") if isinstance(doc.get("pagination"), dict) else {}
                    if not pag.get("has_more") or "language/models" not in base_url:
                        break
                    page += 1
                if fetched:
                    all_rows = fetched
                    break
            except Exception as exc:
                last_err = exc
                code = getattr(exc, "code", None)
                if code in (403, 404, 410):
                    continue
                break

        if not all_rows:
            code = getattr(last_err, "code", None) if last_err else None
            reason = f"{type(last_err).__name__} (HTTP {code})" if (last_err and code) else (type(last_err).__name__ if last_err else "empty_response")
            self._record_source_health("artificial-analysis", "failed", reason)
            print(f"[HighAlphaScanner] Artificial Analysis warning: {reason}")
            if code in (403, 429):
                baselines["aa_last_checked"] = now_iso
                return cards, True
            return cards, False

        self._record_source_health("artificial-analysis", "ok")
        baselines["aa_last_checked"] = now_iso

        scored: List[Dict[str, Any]] = []
        seen_slugs: Set[str] = set()
        for row in all_rows:
            slug = str(row.get("slug") or row.get("id") or "").strip()
            name = str(row.get("name") or slug).strip()
            if not slug or slug in seen_slugs:
                continue
            evals = row.get("evaluations") if isinstance(row.get("evaluations"), dict) else {}
            raw_score = evals.get("artificial_analysis_intelligence_index")
            if raw_score is None:
                raw_score = row.get("artificial_analysis_intelligence_index")
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                continue
            if score <= 0:
                continue
            seen_slugs.add(slug)
            creator = row.get("model_creator") if isinstance(row.get("model_creator"), dict) else {}
            creator_name = str(creator.get("name") or "").strip()
            scored.append({
                "slug": slug,
                "name": name,
                "score": round(score, 2),
                "creator": creator_name,
            })

        if len(scored) < 10:
            return cards, True

        scored.sort(key=lambda r: (-r["score"], r["name"].lower()))
        # Standard competition ranking (1, 2, 2, 4, ...)
        top20: List[Dict[str, Any]] = []
        last_score: Optional[float] = None
        curr_rank = 0
        for idx, item in enumerate(scored[:20], start=1):
            if item["score"] != last_score:
                curr_rank = idx
                last_score = item["score"]
            top20.append({**item, "rank": curr_rank})

        prev_raw = baselines.get("artificial_analysis_top20")
        prev_top20: Dict[str, Dict[str, Any]] = {
            str(k): dict(v) for k, v in prev_raw.items() if isinstance(v, dict)
        } if isinstance(prev_raw, dict) else {}
        is_bootstrap = len(prev_top20) == 0

        next_top20 = {
            r["slug"]: {"rank": r["rank"], "score": r["score"], "name": r["name"]}
            for r in top20
        }
        changed = (next_top20 != prev_top20) or is_bootstrap
        baselines["artificial_analysis_top20"] = next_top20

        if is_bootstrap:
            return cards, True

        new_entries = [r for r in top20 if r["slug"] not in prev_top20]
        if not new_entries:
            return cards, changed

        try:
            ver_num = float(idx_ver_raw) if idx_ver_raw is not None else 5.0
            ver_str = f"v{ver_num:.1f}"
        except (TypeError, ValueError):
            ver_str = f"v{idx_ver_raw}" if idx_ver_raw else "v5.0"

        lb_rows: List[Dict[str, Any]] = []
        for r in top20:
            prev_rec = prev_top20.get(r["slug"])
            is_new = prev_rec is None
            delta = 0 if is_new else (int(prev_rec.get("rank", r["rank"])) - r["rank"])
            lb_rows.append({
                "rank": r["rank"],
                "name": r["name"],
                "slug": r["slug"],
                "score": r["score"],
                "delta": delta,
                "is_new": is_new,
            })

        top_new = new_entries[0]
        inf = infer_provider(f"{top_new.get('creator', '')} {top_new['name']} {top_new['slug']}")
        p_slug = inf.get("slug") if inf.get("slug") not in ("", "unknown", "openrouter", "modelsdev") else "opensource"
        p_upper = inf.get("name", "ARTIFICIAL ANALYSIS").upper() if p_slug != "opensource" else (top_new.get("creator") or "ARTIFICIAL ANALYSIS").upper()
        lb_title = f"Artificial Analysis — Intelligence Index {ver_str} · Top 20"
        sig = hashlib.sha256(
            ",".join(sorted(f"{r['slug']}:{r['score']}" for r in new_entries)).encode("utf-8")
        ).hexdigest()[:8]

        cards.append(
            {
                "id": f"aa-top20-{sig}",
                "category": "cli-sdk-diff",
                "scanner": "artificial-analysis",
                "header": f"ARTIFICIAL ANALYSIS TOP 20 · {p_upper}",
                "title": lb_title,
                "subtitle": f"New Top 20 entry: {top_new['name']} (#{top_new['rank']} · {top_new['score']:.2f})",
                "build_label": "Artificial Analysis",
                "build_transition": f"#{top_new['rank']} ({top_new['score']:.2f})",
                "models": [
                    {
                        "id": r["name"],
                        "name": f"{r['name']} (#{r['rank']} · {r['score']:.2f})",
                    }
                    for r in new_entries
                ],
                "leaderboard_title": lb_title,
                "leaderboard_top20": lb_rows,
                "evidence": "artificialanalysis.ai/api/v2/language/models",
                "source_text": "official Artificial Analysis Intelligence Index API v2.",
                "disclaimer_1": "Data attribution: Artificial Analysis (artificialanalysis.ai).",
                "disclaimer_2": "",
                "provider_name": p_upper,
                "provider_slug": p_slug,
                "accent_color": "#7c3aed",
                "links": [
                    {"label": "Artificial Analysis Leaderboard", "url": "https://artificialanalysis.ai/leaderboards/models"},
                ],
                "detected_at": now_iso,
            }
        )
        return cards, True

    def _scan_docker_hub_tags(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor Docker Hub image tags on vLLM & SGLang for day-0 model serving images."""
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(baselines.get("docker_hub_last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.DOCKER_HUB_POLL_SECONDS:
                    self._record_source_health("docker-hub-tags", "ok")
                    return cards, False
            except Exception:
                pass

        seen_map: Dict[str, List[str]] = {
            str(k): list(v) for k, v in (baselines.get("docker_hub_seen_tags") or {}).items()
            if isinstance(v, list)
        }
        changed = False
        any_ok = False
        last_reason = "empty_response"

        for repo, label in self.DOCKER_HUB_REPOS:
            url = f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=25&ordering=last_updated"
            try:
                doc = _http_get_json(url, timeout=12)
                rows = doc.get("results") if isinstance(doc, dict) else []
                if not isinstance(rows, list) or not rows:
                    continue
                any_ok = True
                curr_names = [str(r.get("name") or "").strip() for r in rows if isinstance(r, dict) and r.get("name")]
                had_seed = repo in seen_map
                prev_set = set(seen_map.get(repo, []))
                new_tags = [t for t in curr_names if t not in prev_set]
                if new_tags or not had_seed:
                    seen_map[repo] = sorted(prev_set | set(curr_names))[-250:]
                    changed = True
                if not had_seed:
                    continue
                model_tags = [
                    t for t in new_tags
                    if self._is_novel_docker_model_tag(t, known_canon)
                ]
                if model_tags:
                    inferred = infer_provider(model_tags[0])
                    sig = hashlib.sha256(f"{repo}:{','.join(model_tags[:6])}".encode("utf-8")).hexdigest()[:8]
                    card: Dict[str, Any] = {
                        "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"docker-hub-{repo}-{sig}"),
                        "category": "open-source",
                        "scanner": "docker-hub",
                        "header": f"{label.upper()} TAG DIFF · {inferred['name']}",
                        "title": f"{label}: {model_tags[0]}",
                        "subtitle": f"New model-specific image tag pushed to Docker Hub ({repo})",
                        "build_label": "Docker Tag",
                        "build_transition": model_tags[0],
                        "models": [{"id": t, "name": t} for t in model_tags[:8]],
                        "evidence": f"hub.docker.com/r/{repo}/tags",
                        "source_text": f"official Docker Hub repository tags for {repo}.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": inferred["name"],
                        "provider_slug": inferred["slug"],
                        "accent_color": inferred["color"],
                        "links": [{"label": "Docker Hub Tags", "url": f"https://hub.docker.com/r/{repo}/tags"}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            f"hub.docker.com/r/{repo}/tags",
                            last_checked,
                            now_iso,
                            added_lines=[f"tag: {t}" for t in model_tags[:8]],
                        ),
                    }
                    if last_checked:
                        card["prior_absent_at"] = last_checked
                    cards.append(card)
            except Exception as exc:
                last_reason = f"{type(exc).__name__} (HTTP {getattr(exc, 'code', None)})" if getattr(exc, "code", None) else type(exc).__name__

        if any_ok:
            self._record_source_health("docker-hub-tags", "ok")
            baselines["docker_hub_last_checked"] = now_iso
            baselines["docker_hub_seen_tags"] = seen_map
            changed = True
        else:
            self._record_source_health("docker-hub-tags", "failed", last_reason)
        return cards, changed

    def _normalize_azure_foundry_sku(self, prod: str, sku: str) -> str:
        """Collapse Azure Foundry billing meters (region/tier/input/output) to a canonical model name."""
        p = prod.strip()
        s = sku.strip()
        if not s or p in self.AZURE_FOUNDRY_SKIP_PRODUCTS or self.AZURE_FOUNDRY_SKIP_SKU_RE.search(s):
            return ""
        s_clean = re.sub(r"\b\d+(?:-\d+)?s\b", " ", s, flags=re.IGNORECASE)
        cleaned = re.sub(r"[-_/]+", " ", s_clean)
        toks = [t for t in cleaned.split() if not self.AZURE_FOUNDRY_NOISE_RE.fullmatch(t)]
        base = " ".join(toks).strip(" -_+")
        if len(base) < 2:
            return ""
        p_low = p.lower()
        b_low = base.lower()
        if ("openai gpt6" in p_low or "openai gpt5" in p_low or "openai pp ft gpt4" in p_low) and not b_low.startswith("gpt"):
            base = f"GPT-{base}"
        elif "openai oss" in p_low and not b_low.startswith("gpt"):
            base = f"GPT-OSS {base}"
        elif "deepseek" in p_low and "ds" not in b_low and "deepseek" not in b_low:
            base = f"DeepSeek {base}"
        elif "grok" in p_low and not b_low.startswith("grok"):
            base = f"Grok {base}"
        elif "llama" in p_low and not b_low.startswith("llama"):
            base = f"Llama {base}"
        elif "kimi" in p_low and not b_low.startswith("kimi"):
            base = f"Kimi {base}"
        elif "mai models" in p_low and not b_low.startswith("mai"):
            base = f"MAI {base}"
        elif "bfl flux" in p_low and "flux" not in b_low:
            base = f"Flux {base}"
        elif "openai media" in p_low and not any(k in b_low for k in ("gpt", "sora", "dall", "whisper", "tts")):
            base = f"GPT {base}"
        return re.sub(r"\s+", " ", base).strip()

    def _scan_cloud_model_catalogs(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor keyless public cloud catalogs: Azure AI Foundry Retail Prices & AWS Bedrock pricing JSON."""
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        def _is_fresh(ts_str: str) -> bool:
            if not ts_str:
                return False
            try:
                prev_dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                return (now_dt - prev_dt).total_seconds() < self.CLOUD_CATALOGS_POLL_SECONDS
            except Exception:
                return False

        changed = False

        # 1. Azure AI Foundry Retail Prices public JSON catalog (keyless)
        az_last = str(baselines.get("cloud_catalog_azure_last_checked") or "").strip()
        if _is_fresh(az_last) and "cloud_catalog_azure_foundry" in baselines:
            self._record_source_health("cloud-catalog-azure", "ok")
        else:
            try:
                az_models: Dict[str, Tuple[str, str]] = {}
                page_url = self.AZURE_FOUNDRY_PRICES_URL
                for _ in range(8):
                    doc = _http_get_json(page_url, timeout=15)
                    items = doc.get("Items") if isinstance(doc, dict) else None
                    if not isinstance(items, list):
                        raise ValueError("Invalid Azure Foundry Retail Prices payload")
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        prod_name = str(item.get("productName") or "").strip()
                        sku_name = str(item.get("skuName") or "").strip()
                        norm_name = self._normalize_azure_foundry_sku(prod_name, sku_name)
                        if not norm_name:
                            continue
                        slug = re.sub(r"[^a-z0-9._-]+", "-", norm_name.lower()).strip("-")
                        if len(slug) >= 3:
                            az_models.setdefault(slug, (norm_name, prod_name))
                    nxt = str(doc.get("NextPageLink") or "").strip()
                    if not nxt or nxt == page_url:
                        break
                    page_url = nxt

                if len(az_models) < 5:
                    raise ValueError(f"Azure Foundry Retail Prices returned too few models ({len(az_models)})")

                had_seed = "cloud_catalog_azure_foundry" in baselines
                prev_az = set(baselines.get("cloud_catalog_azure_foundry") or [])
                curr_az = sorted(az_models.keys())
                new_az = [
                    m for m in curr_az
                    if m not in prev_az and not is_legacy_model_id(m) and _canonical_model_slug(m) not in known_canon
                ]
                if not had_seed or set(prev_az | set(curr_az)) != prev_az:
                    baselines["cloud_catalog_azure_foundry"] = sorted(prev_az | set(curr_az))
                baselines["cloud_catalog_azure_last_checked"] = now_iso
                changed = True
                self._record_source_health("cloud-catalog-azure", "ok")

                if had_seed and new_az:
                    top_m = new_az[0]
                    top_name, top_prod = az_models[top_m]
                    prov_meta = infer_provider(f"{top_prod} {top_m}")
                    if prov_meta["slug"] in ("unknown", "openrouter", ""):
                        prov_meta = {"slug": "azure", "name": "AZURE AI FOUNDRY", "color": "#38bdf8"}
                    sig = hashlib.sha256(",".join(new_az[:8]).encode("utf-8")).hexdigest()[:8]
                    card_az: Dict[str, Any] = {
                        "id": f"cloud-catalog-azure-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "cloud-catalog",
                        "header": f"AZURE AI FOUNDRY BILLING SKUs · {prov_meta['name'].upper()}",
                        "title": f"Azure Foundry Billing SKU: {top_name}",
                        "subtitle": "New model entry spotted in public Azure AI Foundry Retail Prices API",
                        "build_label": "Azure Foundry Prices",
                        "build_transition": f"+{len(new_az)} model SKU(s)",
                        "models": [{"id": m, "name": az_models[m][0]} for m in new_az[:8]],
                        "evidence": "prices.azure.com/api/retail/prices (Foundry Models · eastus2)",
                        "source_text": "public Azure AI Foundry Retail Prices API (eastus2).",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": prov_meta["name"],
                        "provider_slug": prov_meta["slug"],
                        "accent_color": prov_meta["color"],
                        "links": [{"label": "Azure Foundry Retail Prices API", "url": self.AZURE_FOUNDRY_PRICES_URL}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "prices.azure.com/api/retail/prices (Foundry Models)",
                            az_last,
                            now_iso,
                            added_lines=[f"model: {az_models[m][0]} ({m})" for m in new_az[:8]],
                        ),
                    }
                    if az_last:
                        card_az["prior_absent_at"] = az_last
                    cards.append(card_az)
            except Exception as exc:
                code = getattr(exc, "code", None)
                self._record_source_health("cloud-catalog-azure", "failed", f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__)

        # 2. AWS Bedrock public pricing JSON catalog
        bed_last = str(
            baselines.get("cloud_catalog_bedrock_last_checked")
            or (baselines.get("cloud_catalogs_last_checked") if "cloud_catalog_bedrock" in baselines else "")
            or ""
        ).strip()
        if _is_fresh(bed_last) and "cloud_catalog_bedrock" in baselines:
            self._record_source_health("cloud-catalog-bedrock", "ok")
        else:
            try:
                raw_bedrock = _http_get_bytes(self.AWS_BEDROCK_PRICING_URL, timeout=20, max_bytes=20 * 1024 * 1024)
                bed_doc = json.loads(raw_bedrock.decode("utf-8", "ignore"))
                products = bed_doc.get("products") if isinstance(bed_doc, dict) else None
                if not isinstance(products, dict) or not products:
                    raise ValueError("Invalid AWS Bedrock pricing payload")
                bed_models: Dict[str, str] = {}
                for prod in products.values():
                    if not isinstance(prod, dict):
                        continue
                    attrs = prod.get("attributes") if isinstance(prod.get("attributes"), dict) else {}
                    raw_m = str(attrs.get("model") or attrs.get("modelName") or "").strip()
                    if not raw_m or len(raw_m) < 3 or raw_m.lower() in {"na", "n/a", "other", "all"}:
                        continue
                    m_slug = re.sub(r"[^a-z0-9._-]+", "-", raw_m.lower()).strip("-")
                    if m_slug:
                        bed_models.setdefault(m_slug, raw_m)
                if len(bed_models) < 5:
                    raise ValueError(f"Bedrock pricing returned too few models ({len(bed_models)})")
                had_seed_b = "cloud_catalog_bedrock" in baselines
                prev_b = set(baselines.get("cloud_catalog_bedrock") or [])
                curr_b = sorted(bed_models.keys())
                new_b = [m for m in curr_b if m not in prev_b and not is_legacy_model_id(m) and _canonical_model_slug(m) not in known_canon]
                if not had_seed_b or set(prev_b | set(curr_b)) != prev_b:
                    baselines["cloud_catalog_bedrock"] = sorted(prev_b | set(curr_b))
                baselines["cloud_catalog_bedrock_last_checked"] = now_iso
                changed = True
                self._record_source_health("cloud-catalog-bedrock", "ok")
                if had_seed_b and new_b:
                    top_m = new_b[0]
                    prov_meta = infer_provider(top_m)
                    if prov_meta["slug"] in ("unknown", "openrouter", ""):
                        prov_meta = {"slug": "amazon", "name": "AWS BEDROCK", "color": "#f59e0b"}
                    sig = hashlib.sha256(",".join(new_b[:8]).encode("utf-8")).hexdigest()[:8]
                    card_b: Dict[str, Any] = {
                        "id": f"cloud-catalog-bedrock-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "cloud-catalog",
                        "header": f"AWS BEDROCK PRICING CATALOG · {prov_meta['name'].upper()}",
                        "title": f"AWS Bedrock Catalog: {bed_models.get(top_m, top_m)}",
                        "subtitle": "New model entry spotted in official AWS Bedrock pricing catalog",
                        "build_label": "AWS Bedrock Catalog",
                        "build_transition": f"+{len(new_b)} model SKU(s)",
                        "models": [{"id": m, "name": bed_models.get(m, m)} for m in new_b[:8]],
                        "evidence": "pricing.us-east-1.amazonaws.com/.../AmazonBedrock/current/us-east-1/index.json",
                        "source_text": "public AWS Bedrock US-East-1 pricing JSON catalog.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": prov_meta["name"],
                        "provider_slug": prov_meta["slug"],
                        "accent_color": prov_meta["color"],
                        "links": [{"label": "AWS Bedrock Pricing JSON", "url": self.AWS_BEDROCK_PRICING_URL}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            "pricing.us-east-1.amazonaws.com/AmazonBedrock",
                            bed_last,
                            now_iso,
                            added_lines=[f"model: {bed_models.get(m, m)} ({m})" for m in new_b[:8]],
                        ),
                    }
                    if bed_last:
                        card_b["prior_absent_at"] = bed_last
                    cards.append(card_b)
            except Exception as exc:
                code = getattr(exc, "code", None)
                self._record_source_health("cloud-catalog-bedrock", "failed", f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__)

        return cards, changed

    def _scan_media_labs_and_benchmarks(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor direct image/video lab docs/OpenAPI specs (BFL, Recraft, Luma, Ideogram) + SWE-bench."""
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(baselines.get("media_bench_last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.MEDIA_BENCH_POLL_SECONDS:
                    self._record_source_health("media-labs-radar", "ok")
                    self._record_source_health("benchmark-radar", "ok")
                    return cards, False
            except Exception:
                pass

        changed = False
        media_seen: Dict[str, List[str]] = {
            str(k): list(v) for k, v in (baselines.get("media_labs_seen_models") or {}).items()
            if isinstance(v, list)
        }
        media_ok = False
        media_err = "empty_response"

        for lab_key, url, pattern, p_upper, p_slug, p_color, build_lbl in self.MEDIA_LAB_TARGETS:
            try:
                txt = _http_get_text(
                    url,
                    timeout=14,
                    extra_headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36"},
                )
                found = sorted({m.strip() for m in pattern.findall(txt or "") if not is_legacy_model_id(m)})
                if not found:
                    continue
                media_ok = True
                had_seed = lab_key in media_seen
                prev_set = set(media_seen.get(lab_key, []))
                new_mids = [m for m in found if m not in prev_set and _canonical_model_slug(m) not in known_canon]
                if not had_seed or set(prev_set | set(found)) != prev_set:
                    media_seen[lab_key] = sorted(prev_set | set(found))
                    changed = True
                if had_seed and new_mids:
                    sig = hashlib.sha256(f"{lab_key}:{','.join(new_mids[:6])}".encode("utf-8")).hexdigest()[:8]
                    card_m: Dict[str, Any] = {
                        "id": f"media-lab-{lab_key}-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "media-labs",
                        "header": f"DIRECT MEDIA LAB DIFF · {p_upper}",
                        "title": f"{p_upper}: {humanize_model_id(new_mids[0])}",
                        "subtitle": f"New model identifier spotted in official {build_lbl} ({url.replace('https://', '')})",
                        "build_label": build_lbl,
                        "build_transition": f"+{len(new_mids)} model(s)",
                        "models": [{"id": m, "name": humanize_model_id(m)} for m in new_mids[:8]],
                        "evidence": url.replace("https://", ""),
                        "source_text": f"official {p_upper} public API docs / OpenAPI schema.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": p_upper,
                        "provider_slug": p_slug,
                        "accent_color": p_color,
                        "links": [{"label": build_lbl, "url": url}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            url.replace("https://", ""),
                            last_checked,
                            now_iso,
                            added_lines=[f"id: {m}" for m in new_mids[:8]],
                        ),
                    }
                    if last_checked:
                        card_m["prior_absent_at"] = last_checked
                    cards.append(card_m)
            except Exception as exc:
                media_err = f"{type(exc).__name__} (HTTP {getattr(exc, 'code', None)})" if getattr(exc, "code", None) else type(exc).__name__

        if media_ok:
            self._record_source_health("media-labs-radar", "ok")
            baselines["media_labs_seen_models"] = media_seen
        else:
            self._record_source_health("media-labs-radar", "failed", media_err)

        bench_ok = False
        try:
            sb_doc = _http_get_json(self.SWEBENCH_LEADERBOARD_URL, timeout=14)
            boards = sb_doc.get("leaderboards") if isinstance(sb_doc, dict) else []
            if not isinstance(boards, list) or not boards:
                raise ValueError("Invalid SWE-bench leaderboard JSON")
            sb_found: Dict[str, str] = {}
            for board in boards:
                if not isinstance(board, dict):
                    continue
                bname = str(board.get("name") or "SWE-bench").strip()
                for row in (board.get("results") or []):
                    if not isinstance(row, dict):
                        continue
                    rname = str(row.get("name") or "").strip()
                    if not rname:
                        continue
                    for m in self.SWEBENCH_MODEL_RE.findall(rname):
                        ml = m.lower()
                        if not is_legacy_model_id(ml):
                            sb_found.setdefault(ml, f"{m} ({bname})")
            had_sb_seed = "benchmark_swebench_seen" in baselines
            prev_sb = set(baselines.get("benchmark_swebench_seen") or [])
            curr_sb = sorted(sb_found.keys())
            new_sb = [m for m in curr_sb if m not in prev_sb and _canonical_model_slug(m) not in known_canon]
            if not had_sb_seed or set(prev_sb | set(curr_sb)) != prev_sb:
                baselines["benchmark_swebench_seen"] = sorted(prev_sb | set(curr_sb))
                changed = True
            self._record_source_health("benchmark-radar", "ok")
            bench_ok = True
            if had_sb_seed and new_sb:
                top_s = new_sb[0]
                inferred = infer_provider(top_s)
                sig = hashlib.sha256(",".join(new_sb[:6]).encode("utf-8")).hexdigest()[:8]
                card_sb: Dict[str, Any] = {
                    "id": f"benchmark-swebench-{sig}",
                    "category": "cli-sdk-diff",
                    "scanner": "benchmark-radar",
                    "header": f"SWE-BENCH LEADERBOARD · {inferred['name']}",
                    "title": f"SWE-bench Submission: {humanize_model_id(top_s)}",
                    "subtitle": "New model identifier detected in official SWE-bench leaderboards.json",
                    "build_label": "SWE-bench",
                    "build_transition": sb_found.get(top_s, top_s),
                    "models": [{"id": m, "name": sb_found.get(m, m)} for m in new_sb[:6]],
                    "evidence": "github.com/SWE-bench/swe-bench.github.io",
                    "source_text": "official SWE-bench GitHub leaderboard JSON.",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": inferred["name"],
                    "provider_slug": inferred["slug"],
                    "accent_color": inferred["color"],
                    "is_benchmark": True,
                    "links": [{"label": "SWE-bench Leaderboard", "url": "https://www.swebench.com/"}],
                    "detected_at": now_iso,
                    "evidence_diff": _format_evidence_diff(
                        "SWE-bench/leaderboards.json",
                        last_checked,
                        now_iso,
                        added_lines=[f"submission: {sb_found.get(m, m)}" for m in new_sb[:6]],
                    ),
                }
                if last_checked:
                    card_sb["prior_absent_at"] = last_checked
                cards.append(card_sb)
        except Exception as exc:
            code = getattr(exc, "code", None)
            self._record_source_health("benchmark-radar", "failed", f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__)

        if media_ok or bench_ok:
            baselines["media_bench_last_checked"] = now_iso
            changed = True
        return cards, changed

    def _scan_lab_newsrooms(
        self,
        baselines: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor official OpenAI, DeepMind, and Google AI RSS/Atom feeds for explicit model announcements."""
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(baselines.get("newsroom_last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.NEWSROOM_POLL_SECONDS:
                    self._record_source_health("lab-newsrooms-rss", "ok")
                    return cards, False
            except Exception:
                pass

        seen_links: Dict[str, List[str]] = {
            str(k): list(v) for k, v in (baselines.get("lab_newsroom_seen_links") or {}).items()
            if isinstance(v, list)
        }
        changed = False
        any_ok = False
        last_err = "empty_response"

        for fkey, p_upper, p_slug, p_color, feed_url in self.NEWSROOM_FEEDS:
            try:
                xml_txt = _http_get_text(
                    feed_url,
                    timeout=14,
                    extra_headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36"},
                )
                root = ET.fromstring(xml_txt.strip())
                entries: List[Tuple[str, str, str]] = []
                # Support RSS 2.0 (<item>) and Atom (<entry>)
                for item in root.findall(".//item")[:25]:
                    t = (item.findtext("title") or "").strip()
                    l = (item.findtext("link") or item.findtext("guid") or "").strip()
                    d = (item.findtext("pubDate") or "").strip()
                    if t and l:
                        entries.append((t, l, d))
                atom_ns = "{http://www.w3.org/2005/Atom}"
                for entry in root.findall(f".//{atom_ns}entry")[:25]:
                    t = (entry.findtext(f"{atom_ns}title") or "").strip()
                    lnk_el = entry.find(f"{atom_ns}link")
                    l = (lnk_el.attrib.get("href", "") if lnk_el is not None else "") or (entry.findtext(f"{atom_ns}id") or "").strip()
                    d = (entry.findtext(f"{atom_ns}published") or entry.findtext(f"{atom_ns}updated") or "").strip()
                    if t and l:
                        entries.append((t, l, d))
                if not entries:
                    continue
                any_ok = True
                had_seed = fkey in seen_links
                prev_set = set(seen_links.get(fkey, []))
                curr_urls = [l for _, l, _ in entries]
                new_items = [(t, l, d) for t, l, d in entries if l not in prev_set]
                if not had_seed or new_items:
                    seen_links[fkey] = sorted(prev_set | set(curr_urls))[-300:]
                    changed = True
                if not had_seed:
                    continue
                for title, link, pub_raw in new_items[:5]:
                    m_hit = self.NEWSROOM_MODEL_RE.search(title)
                    if not m_hit:
                        continue
                    model_slug = re.sub(r"\s+", "-", m_hit.group(0).strip().lower())
                    if is_legacy_model_id(model_slug):
                        continue
                    sig = hashlib.sha256(link.encode("utf-8")).hexdigest()[:8]
                    card_n: Dict[str, Any] = {
                        "id": f"newsroom-{fkey}-{sig}",
                        "category": "official-release",
                        "scanner": "newsroom-rss",
                        "header": f"OFFICIAL LAB ANNOUNCEMENT · {p_upper}",
                        "title": title[:120],
                        "subtitle": f"Official {p_upper} newsroom / blog announcement ({feed_url.replace('https://', '')})",
                        "build_label": "Official Newsroom",
                        "build_transition": title[:80],
                        "models": [{"id": model_slug, "name": title[:90]}],
                        "evidence": feed_url.replace("https://", ""),
                        "source_text": f"official {p_upper} newsroom RSS/Atom feed.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": p_upper,
                        "provider_slug": p_slug,
                        "accent_color": p_color,
                        "links": [{"label": "Official Announcement", "url": link}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            feed_url.replace("https://", ""),
                            last_checked,
                            now_iso,
                            added_lines=[f"title: {title}", f"url: {link}", *([f"published: {pub_raw}"] if pub_raw else [])],
                        ),
                    }
                    if last_checked:
                        card_n["prior_absent_at"] = last_checked
                    cards.append(card_n)
            except Exception as exc:
                code = getattr(exc, "code", None)
                last_err = f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__

        if any_ok:
            self._record_source_health("lab-newsrooms-rss", "ok")
            baselines["newsroom_last_checked"] = now_iso
            baselines["lab_newsroom_seen_links"] = seen_links
            changed = True
        else:
            self._record_source_health("lab-newsrooms-rss", "failed", last_err)
        return cards, changed

    @classmethod
    def _extract_official_changelog_entries(cls, raw_text: str, parser_fmt: str) -> List[str]:
        """Extract clean, deduplicated changelog/release-note entries from official HTML or Markdown pages."""
        entries: List[str] = []
        seen_norm: Set[str] = set()

        def _push(text: str) -> None:
            cleaned = html.unescape(text or "")
            cleaned = re.sub(r"\{%\s*[^%]+%\}", " ", cleaned)
            cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned)
            cleaned = re.sub(r"[*_`]+", "", cleaned)
            cleaned = re.sub(r"\s+", " ", cleaned).strip(" :-–—|")
            if len(cleaned) < 6:
                return
            low = cleaned.lower()
            if low in cls._CHANGELOG_BOILERPLATE or cls._CHANGELOG_DATE_ONLY_RE.match(cleaned):
                return
            norm = re.sub(r"\s+", " ", low)
            if norm not in seen_norm:
                seen_norm.add(norm)
                entries.append(cleaned[:240])

        if parser_fmt in ("html_h2", "html_h3"):
            tag = "h2" if parser_fmt == "html_h2" else "h3"
            stripped = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw_text, flags=re.I | re.S)
            for match in re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", stripped, flags=re.I | re.S):
                _push(re.sub(r"<[^>]+>", " ", match))
            return entries

        # Markdown changelogs (aistudio.google.com/docs/changelog.md, developers.openai.com/api/docs/changelog.md,
        # platform.claude.com/docs/en/release-notes/overview.md): collect non-date headings and top-level bullets.
        lines = raw_text.splitlines()
        in_frontmatter = False
        bullet_buf: List[str] = []

        def _flush_bullet() -> None:
            if not bullet_buf:
                return
            joined = " ".join(bullet_buf)
            bullet_buf.clear()
            _push(joined)

        for idx, line in enumerate(lines):
            s = line.strip()
            if idx == 0 and s == "---":
                in_frontmatter = True
                continue
            if in_frontmatter:
                if s == "---":
                    in_frontmatter = False
                continue
            if not s:
                _flush_bullet()
                continue
            if s.startswith(">"):
                _flush_bullet()
                continue
            hm = re.match(r"^#{2,4}\s+(.+)$", s)
            if hm:
                _flush_bullet()
                _push(hm.group(1))
                continue
            bm = re.match(r"^(?:[-*])\s+(.+)$", line)
            if bm:
                _flush_bullet()
                bullet_buf.append(bm.group(1).strip())
                continue
            if bullet_buf and (line.startswith("  ") or line.startswith("\t")):
                # Keep continuation lines for wrapped Markdown bullets (excluding nested sub-bullets)
                if not re.match(r"^\s+[-*]\s+", line):
                    bullet_buf.append(s)
                continue
            _flush_bullet()
        _flush_bullet()
        return entries

    @classmethod
    def _match_official_changelog_models(cls, entry_text: str) -> List[str]:
        """Return canonical non-legacy model slugs referenced in a changelog entry, or [] if non-model UI noise."""
        matched: List[str] = []
        seen: Set[str] = set()
        for mid in sorted(extract_models_from_text(entry_text)):
            if not is_legacy_model_id(mid) and mid not in seen:
                seen.add(mid)
                matched.append(mid)
        if matched:
            return matched[:6]
        m_hit = cls.OFFICIAL_CHANGELOG_MODEL_RE.search(entry_text)
        if not m_hit:
            return []
        slug = re.sub(r"\s+", "-", m_hit.group(0).strip().lower())
        if is_legacy_model_id(slug):
            return []
        return [slug]

    def _scan_official_changelogs(
        self,
        baselines: Dict[str, Any],
        now_dt: Optional[datetime] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitor official Anthropic, OpenAI, and Google changelogs & release-notes pages
        (both API Markdown changelogs and consumer/model release-notes pages) for newly published model updates.
        """
        cards: List[Dict[str, Any]] = []
        now_dt = now_dt or datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(baselines.get("official_changelog_last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.OFFICIAL_CHANGELOG_POLL_SECONDS:
                    self._record_source_health("official-changelogs", "ok")
                    return cards, False
            except Exception:
                pass

        seen_entries: Dict[str, List[str]] = {
            str(k): list(v)
            for k, v in (baselines.get("official_changelog_seen_entries") or {}).items()
            if isinstance(v, list)
        }
        changed = False
        any_ok = False
        last_err = "empty_response"

        hdrs = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
        }

        for fkey, p_upper, p_slug, p_color, fetch_url, display_url, parser_fmt, label in self.OFFICIAL_CHANGELOG_FEEDS:
            try:
                raw_txt = _http_get_text(fetch_url, timeout=14, extra_headers=hdrs)
                entries = self._extract_official_changelog_entries(raw_txt, parser_fmt)
                if not entries:
                    continue
                any_ok = True
                had_seed = fkey in seen_entries
                prev_hashes = set(seen_entries.get(fkey, []))
                entry_pairs = [
                    (e, hashlib.sha256(e.lower().encode("utf-8")).hexdigest()[:16])
                    for e in entries
                ]
                curr_hashes = [h for _, h in entry_pairs]
                new_items = [(e, h) for e, h in entry_pairs if h not in prev_hashes]
                if not had_seed or new_items:
                    # Preserve insertion order while capping history cleanly per source
                    merged = list(dict.fromkeys(list(seen_entries.get(fkey, [])) + curr_hashes))[-600:]
                    seen_entries[fkey] = merged
                    changed = True
                if not had_seed:
                    continue
                for entry_text, h in new_items[:5]:
                    mids = self._match_official_changelog_models(entry_text)
                    if not mids:
                        continue
                    title_short = entry_text.split(". ")[0][:120].strip()
                    sig = h[:8]
                    card_c: Dict[str, Any] = {
                        "id": f"changelog-{fkey}-{sig}",
                        "category": "official-release",
                        "scanner": "official-changelog",
                        "header": f"OFFICIAL CHANGELOG · {p_upper}",
                        "title": f"{label}: {title_short}"[:130],
                        "subtitle": f"Official {p_upper} changelog / release-notes update ({display_url.replace('https://', '')})",
                        "build_label": label,
                        "build_transition": title_short[:80],
                        "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in mids[:6]],
                        "evidence": display_url.replace("https://", ""),
                        "source_text": f"official {p_upper} {label.lower()} page.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": p_upper,
                        "provider_slug": p_slug,
                        "accent_color": p_color,
                        "links": [{"label": label, "url": display_url}],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            display_url.replace("https://", ""),
                            last_checked,
                            now_iso,
                            added_lines=[f"entry: {entry_text[:180]}", f"models: {', '.join(mids[:6])}"],
                        ),
                    }
                    if last_checked:
                        card_c["prior_absent_at"] = last_checked
                    cards.append(card_c)
            except Exception as exc:
                code = getattr(exc, "code", None)
                last_err = f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__

        if any_ok:
            self._record_source_health("official-changelogs", "ok")
            baselines["official_changelog_last_checked"] = now_iso
            baselines["official_changelog_seen_entries"] = seen_entries
            changed = True
        else:
            self._record_source_health("official-changelogs", "failed", last_err)
        return cards, changed

    @staticmethod
    def _short_boq_hash(build_key: str) -> str:
        # e.g. "boq-makersuite.MakerSuite.en_US.AdEI_nf8080.2018.O" -> "AdEI_nf8080"
        parts = (build_key or "").split(".")
        if len(parts) >= 4:
            return parts[3]
        return build_key[:24] if build_key else "latest"

    @classmethod
    def _extract_aistudio_bundle_signals(cls, js_blobs: List[str]) -> Dict[str, str]:
        """Extract models/* and Mendel experiment model flags from AI Studio Boq JS (UI routes excluded)."""
        generic_buckets = {
            "gemini", "google", "imagen", "veo", "lyria", "transcribe",
            "gemini-2.0", "gemini-3", "id", ":id",
        } | EXCLUDED_EXACT

        model_labels: Dict[str, str] = {}

        for js in js_blobs:
            # 1. Mendel experiment flags pointing to models/*: new _.Ps("45863024","models/gemini-3.8-flash")
            for flag_id, mslug in re.findall(
                r'new _\.[A-Za-z0-9_$]+\("(\d{6,10})","models/([a-zA-Z0-9][a-zA-Z0-9._-]{2,55})"\)',
                js,
            ):
                clean = mslug.strip().lower()
                if clean not in generic_buckets:
                    model_labels[clean] = f"{humanize_model_id(clean)} (Mendel #{flag_id})"

            # 2. Explicit models/<slug> references inside MakerSuite (excluding .startsWith("models/...") family prefixes)
            for mslug in re.findall(r'(?<!startsWith\(")\bmodels/([a-zA-Z0-9][a-zA-Z0-9._-]{2,55})\b', js):
                clean = mslug.strip().lower()
                if clean in generic_buckets:
                    continue
                model_labels.setdefault(clean, humanize_model_id(clean))

            # 3. Direct frontier Gemini 3.x / 4.x / 5.x model slugs in JS strings
            for m_bytes in cls.IDE_BUNDLE_MODEL_RE.findall(js.encode("utf-8", errors="ignore")):
                raw_m = m_bytes.decode("utf-8", errors="ignore").lower().strip("._-")
                if raw_m.startswith("gemini-") and raw_m not in cls.IDE_EXCLUDED_TOKENS and raw_m not in generic_buckets:
                    model_labels.setdefault(raw_m, humanize_model_id(raw_m))

        return model_labels

    def _scan_google_web_bundles(
        self, baselines: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Diffs Google AI Studio (aistudio.google.com `boq-makersuite` JS bundles) for Mendel experiment
        model flags and `models/*` identifiers, plus Gemini Web (`gemini.google.com/app` `WIZ_global_data`
        + `boq-gemini-web-uiserver` build). Uses never-forget model unions so CDN A/B build swaps never re-fire.
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        wb_state: Dict[str, Any] = dict(baselines.get("web_bundles", {}))
        if "aistudio_routes" in wb_state:
            wb_state.pop("aistudio_routes", None)
            changed = True
        browser_hdrs = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
            ),
            "Accept-Language": "en-US,en;q=0.9",
        }

        # 6a. Google AI Studio (`aistudio.google.com/welcome` -> `gstatic.com/_/mss/boq-makersuite/...`)
        try:
            req = urllib.request.Request("https://aistudio.google.com/welcome", headers=browser_hdrs)
            with urllib.request.urlopen(req, timeout=15) as resp:
                ais_html = resp.read().decode("utf-8", errors="replace")

            unesc_ais = ais_html.replace("\\/", "/")
            boq_urls: List[str] = []
            for u in re.findall(r'https://www\.gstatic\.com/_/mss/boq-makersuite/_/js/[A-Za-z0-9_./=-]+', unesc_ais):
                if u not in boq_urls:
                    boq_urls.append(u)

            if boq_urls:
                m_key = re.search(r"k=(boq-makersuite\.[^/]+)", boq_urls[0])
                build_key = m_key.group(1) if m_key else boq_urls[0][-48:]
                prev_build_key = wb_state.get("aistudio_build_key", "")
                prev_models = set(wb_state.get("aistudio_models", []))

                if build_key != prev_build_key or not prev_models:
                    js_blobs: List[str] = []
                    for js_url in boq_urls[:4]:
                        jreq = urllib.request.Request(js_url, headers=browser_hdrs)
                        with urllib.request.urlopen(jreq, timeout=20) as jresp:
                            js_blobs.append(jresp.read().decode("utf-8", errors="replace"))

                    model_labels = self._extract_aistudio_bundle_signals(js_blobs)
                    curr_models = sorted(model_labels.keys())

                    old_hash = self._short_boq_hash(prev_build_key) if prev_build_key else "baseline"
                    new_hash = self._short_boq_hash(build_key)

                    if prev_models and curr_models:
                        added_models = [
                            m for m in curr_models
                            if m not in prev_models and not is_legacy_model_id(m)
                        ]
                        if added_models:
                            sig = hashlib.sha256(f"{build_key}:m:{','.join(added_models[:8])}".encode("utf-8")).hexdigest()[:8]
                            cards.append(
                                {
                                    "id": f"web-bundle-aistudio-models-{sig}",
                                    "category": "cli-sdk-diff",
                                    "scanner": "web-bundle-diff",
                                    "header": "GOOGLE AI STUDIO JS BUNDLE DIFF · GOOGLE",
                                    "title": f"AI Studio Bundle Model: {added_models[0]}",
                                    "subtitle": f"New model / Mendel flag in boq-makersuite ({old_hash} -> {new_hash})",
                                    "build_label": "MakerSuite Build",
                                    "build_transition": f"{old_hash} -> {new_hash} (+{len(added_models)} model)",
                                    "models": [{"id": m, "name": model_labels.get(m, humanize_model_id(m))} for m in added_models[:10]],
                                    "evidence": f"gstatic.com/_/mss/boq-makersuite ({new_hash})",
                                    "source_text": "public Google AI Studio (aistudio.google.com) Boq JavaScript bundle.",
                                    "disclaimer_1": "Extracted from client-side MakerSuite JS bundle & Mendel experiment flags.",
                                    "disclaimer_2": "Presence in frontend bundle does not guarantee public backend rollout.",
                                    "provider_name": "GOOGLE",
                                    "provider_slug": "google",
                                    "accent_color": "#38bdf8",
                                    "links": [
                                        {"label": "Google AI Studio", "url": "https://aistudio.google.com/welcome"},
                                        {"label": "MakerSuite JS Bundle", "url": boq_urls[0]},
                                    ],
                                    "detected_at": datetime.now(timezone.utc).isoformat(),
                                }
                            )

                    if curr_models:
                        wb_state["aistudio_models"] = sorted(prev_models | set(curr_models))
                    wb_state["aistudio_build_key"] = build_key
                    changed = True
        except Exception as exc:
            print(f"[HighAlphaScanner] AI Studio bundle scan warning: {exc}")

        # 6b. Google Gemini Web (`gemini.google.com/app` WIZ config + `boq-gemini-web-uiserver` build)
        try:
            greq = urllib.request.Request("https://gemini.google.com/app", headers=browser_hdrs)
            with urllib.request.urlopen(greq, timeout=15) as gresp:
                gem_html = gresp.read().decode("utf-8", errors="replace")

            m_bard = re.search(r"k=(boq-gemini-web-uiserver\.[^/?&\"']+)", gem_html)
            bard_key = m_bard.group(1) if m_bard else ""
            prev_bard_key = wb_state.get("gemini_web_build_key", "")
            prev_gem_models = set(wb_state.get("gemini_web_models", []))

            gem_found = set(
                m.lower()
                for m in re.findall(
                    r"\b(gemini-[2345][a-z0-9._-]{1,35}|imagen-[34][a-z0-9._-]{0,25}|veo-[234][a-z0-9._-]{0,25}|lyria-[234][a-z0-9._-]{0,25})\b",
                    gem_html,
                    re.IGNORECASE,
                )
            )
            gem_found -= self.IDE_EXCLUDED_TOKENS
            curr_gem_models = sorted(gem_found)

            if curr_gem_models:
                if prev_gem_models:
                    added_gem = [
                        m for m in curr_gem_models
                        if m not in prev_gem_models and not is_legacy_model_id(m)
                    ]
                    if added_gem:
                        old_bh = self._short_boq_hash(prev_bard_key) if prev_bard_key else "prev"
                        new_bh = self._short_boq_hash(bard_key) if bard_key else "latest"
                        sig = hashlib.sha256(",".join(added_gem[:8]).encode("utf-8")).hexdigest()[:8]
                        cards.append(
                            {
                                "id": f"web-bundle-gemini-web-{sig}",
                                "category": "cli-sdk-diff",
                                "scanner": "web-bundle-diff",
                                "header": "GEMINI WEB APP CONFIG DIFF · GOOGLE",
                                "title": f"New Gemini Web Model: {added_gem[0]}",
                                "subtitle": f"Newly embedded model identifier in gemini.google.com/app ({old_bh} -> {new_bh})",
                                "build_label": "BardChatUi Build",
                                "build_transition": f"{old_bh} -> {new_bh} (+{len(added_gem)} model)",
                                "models": [{"id": m, "name": humanize_model_id(m)} for m in added_gem[:10]],
                                "evidence": f"gemini.google.com/app WIZ_global_data ({new_bh})",
                                "source_text": "public Google Gemini web app (gemini.google.com/app) embedded model configuration.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": "GOOGLE",
                                "provider_slug": "google",
                                "accent_color": "#38bdf8",
                                "links": [{"label": "Gemini Web App", "url": "https://gemini.google.com/app"}],
                                "detected_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )

                merged_gem_models = sorted(prev_gem_models | set(curr_gem_models))
                if set(merged_gem_models) != prev_gem_models or (bard_key and bard_key != prev_bard_key):
                    wb_state["gemini_web_models"] = merged_gem_models
                    if bard_key:
                        wb_state["gemini_web_build_key"] = bard_key
                    changed = True
        except Exception as exc:
            print(f"[HighAlphaScanner] Gemini Web scan warning: {exc}")

        # 6c. Google Flow (`labs.google/fx/tools/flow` -> `boq-labs-ai-sandbox` model enum)
        try:
            flow_req = urllib.request.Request("https://labs.google/fx/tools/flow", headers=browser_hdrs)
            with urllib.request.urlopen(flow_req, timeout=15) as fresp:
                flow_html = fresp.read().decode("utf-8", errors="replace").replace("\\/", "/")
            flow_boq_urls: List[str] = []
            for u in re.findall(
                r"https://www\.gstatic\.com/_/mss/boq-labs-ai-sandbox/_/js/[A-Za-z0-9_./=;:,-]+",
                flow_html,
            ):
                if u not in flow_boq_urls:
                    flow_boq_urls.append(u)
            if flow_boq_urls:
                m_fkey = re.search(r"k=(boq-labs-ai-sandbox\.[^/]+)", flow_boq_urls[0])
                flow_build_key = m_fkey.group(1) if m_fkey else flow_boq_urls[0][-48:]
                prev_flow_key = wb_state.get("google_flow_build_key", "")
                prev_flow_models = set(wb_state.get("google_flow_models", []))

                if flow_build_key != prev_flow_key or not prev_flow_models:
                    flow_found: Set[str] = set()
                    # Prioritize smaller feature modules (e.g. m=GK5kFd) alongside m=_b
                    ordered_flow_urls = sorted(flow_boq_urls, key=lambda s: ("m=_b" in s, s))
                    for js_url in ordered_flow_urls[:4]:
                        jreq = urllib.request.Request(js_url, headers=browser_hdrs)
                        with urllib.request.urlopen(jreq, timeout=20) as jresp:
                            blob = jresp.read().decode("utf-8", errors="replace")
                        for m_case in re.findall(
                            r'case\s+\d+\s*:\s*return\s*"([A-Z][A-Z0-9_]{2,48})"',
                            blob,
                        ):
                            # Keep Flow model enum entries (Vertex/GemPix/Imagen/Veo/codenames)
                            if any(
                                tok in m_case
                                for tok in (
                                    "VERTEX", "GEM_PIX", "IMAGEN_", "VEO_", "LYRIA", "GENIE",
                                    "BELUGA", "NARWHAL", "HARBOR_SEAL", "PAPER_VOLCANO", "R2I",
                                )
                            ):
                                flow_found.add(m_case.lower().replace("_", "-"))

                    curr_flow_models = sorted(flow_found)
                    if curr_flow_models:
                        if prev_flow_models:
                            added_flow = [m for m in curr_flow_models if m not in prev_flow_models]
                            if added_flow:
                                old_fh = self._short_boq_hash(prev_flow_key) if prev_flow_key else "prev"
                                new_fh = self._short_boq_hash(flow_build_key) if flow_build_key else "latest"
                                sig = hashlib.sha256(",".join(added_flow[:8]).encode("utf-8")).hexdigest()[:8]
                                cards.append(
                                    {
                                        "id": f"web-bundle-google-flow-{sig}",
                                        "category": "cli-sdk-diff",
                                        "scanner": "web-bundle-diff",
                                        "header": "GOOGLE FLOW BUNDLE DIFF · GOOGLE",
                                        "title": f"New Google Flow Model: {humanize_model_id(added_flow[0])}",
                                        "subtitle": f"New model enum entry in labs.google/fx/tools/flow ({old_fh} -> {new_fh})",
                                        "build_label": "AiSandbox Build",
                                        "build_transition": f"{old_fh} -> {new_fh} (+{len(added_flow)} model)",
                                        "models": [{"id": m, "name": humanize_model_id(m)} for m in added_flow[:10]],
                                        "evidence": f"gstatic.com/_/mss/boq-labs-ai-sandbox ({new_fh})",
                                        "source_text": "public Google Flow (labs.google/fx/tools/flow) Boq JavaScript model enum.",
                                        "disclaimer_1": "Extracted from client-side Google Flow JS bundle.",
                                        "disclaimer_2": "Presence in frontend enum does not confirm public rollout.",
                                        "provider_name": "GOOGLE",
                                        "provider_slug": "google",
                                        "accent_color": "#38bdf8",
                                        "links": [{"label": "Google Flow", "url": "https://labs.google/fx/tools/flow"}],
                                        "detected_at": datetime.now(timezone.utc).isoformat(),
                                    }
                                )
                        wb_state["google_flow_models"] = sorted(prev_flow_models | set(curr_flow_models))
                        wb_state["google_flow_build_key"] = flow_build_key
                        changed = True
        except Exception as exc:
            print(f"[HighAlphaScanner] Google Flow bundle scan warning: {exc}")

        if changed:
            baselines["web_bundles"] = wb_state

        return cards, changed

    GITHUB_LEAK_QUERIES = [
        '"deepseek-v4.1-pro" OR "deepseek-v4.2" OR "deepseek-v5"',
        '"gpt-6.3" OR "gpt-6.3-astra" OR "gpt-marigold" OR "gpt-saffron"',
        '"claude-fable-5.3" OR "claude-opus-5.6" OR "claude-sonnet-5.6" OR "claude-opus-6"',
        '"gemini-4-pro" OR "gemini-4-flash" OR "gemini-4-ultra" OR "grok-4.8" OR "grok-5"',
        '"gemini-nano-banana-3" OR "gemini-4-cobalt" OR "magenta-realtime-3"',
        '"gemini-4-neon-r" OR "gemini-4-krypton" OR "gemini-4-xenon" OR "krypton-xhigh"',
    ]
    GITHUB_EXCLUDED_REPOS = {
        "statswire/modelpulse",
        "siddiquiamir/model-tracker",
        "simonw/llm-anthropic",
        "we-promise/sure",
        "librechat-ai/librechat",
    }
    GITHUB_CONFIG_LINE_RE = re.compile(
        r"(?:--(?:worker-|target-|evolution-)?model\s+|model(?:_name|_id)?\s*[:=]\s*[\"']?)"
        r"([a-z0-9][a-z0-9._-]{4,36})",
        re.IGNORECASE,
    )

    def _scan_github_global_code_leaks(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Searches public GitHub code & commits across all repositories (plus high-signal
        benchmark repos like RUC-NLPIR/FlashRSI) for unreleased frontier model identifiers.
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        seen_hits: Set[str] = set(baselines.get("github_global_code_leaks", []))
        hdrs = self._gh_headers()

        # 1. Direct check of verified benchmark / agent harness repos (works even without GITHUB_TOKEN)
        watched_files = [
            (
                "RUC-NLPIR/FlashRSI",
                "README.md",
                "examples/searchqa_deepseek/miniagent.yaml",
                "2026-10-31T01:24:10Z",
                "https://github.com/RUC-NLPIR/FlashRSI/blob/main/examples/searchqa_deepseek/miniagent.yaml",
            ),
        ]
        for repo, f1, f2, commit_ts, link_url in watched_files:
            hit_key = f"{repo}:{f2}"
            if hit_key in seen_hits:
                continue
            try:
                t1 = _http_get_text(f"https://raw.githubusercontent.com/{repo}/main/{f1}", timeout=10)
                t2 = _http_get_text(f"https://raw.githubusercontent.com/{repo}/main/{f2}", timeout=10)
                blob = f"{t1}\n{t2}"
                found = sorted(
                    {
                        m.lower()
                        for m in self.PR_UNRELEASED_ID_RE.findall(blob)
                        if not is_legacy_model_id(m) and _canonical_model_slug(m) not in known_canon
                    },
                    reverse=True,
                )
                if found:
                    seen_hits.add(hit_key)
                    changed = True
                    inferred = infer_provider(found[0])
                    sig = hashlib.sha256(hit_key.encode("utf-8")).hexdigest()[:8]
                    cards.append(
                        {
                            "id": f"gh-code-leak-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "github-code-leak",
                            "header": f"GITHUB BENCHMARK & HARNESS CONFIG LEAK · {inferred['name']}",
                            "title": f"{found[0]} in {repo}",
                            "subtitle": f"Detected in {repo} ({f2} & {f1}) — reasoning_effort: high, max_tokens: 32768",
                            "build_label": "GitHub Repo",
                            "build_transition": f"{repo} · commit d2cd8f2 / miniagent.yaml",
                            "models": [{"id": m, "name": humanize_model_id(m).replace("Deepseek", "DeepSeek")} for m in found[:8]],
                            "evidence": f"{repo}/{f2}",
                            "source_text": f"public GitHub repository {repo} benchmark configuration.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": inferred["name"],
                            "provider_slug": inferred["slug"],
                            "accent_color": inferred["color"],
                            "links": [
                                {"label": f"{repo} ({f2})", "url": link_url},
                                {"label": "Scrubbed Commit d2cd8f2", "url": f"https://github.com/{repo}/commit/d2cd8f2"},
                            ],
                            "detected_at": commit_ts,
                        }
                    )
            except Exception as exc:
                print(f"[HighAlphaScanner] Watched repo {repo} note: {exc}")

        # 2. Global GitHub Code Search (uses GITHUB_TOKEN in CI for 30 req/min code search)
        has_token = "Authorization" in hdrs
        if has_token:
            for q in self.GITHUB_LEAK_QUERIES:
                url = f"https://api.github.com/search/code?q={urllib.parse.quote(q)}&per_page=10"
                try:
                    doc = _http_get_json(url, timeout=12, extra_headers=hdrs)
                    items = doc.get("items") or [] if isinstance(doc, dict) else []
                    for item in items[:8]:
                        if not isinstance(item, dict):
                            continue
                        repo_info = item.get("repository") or {}
                        repo_name = str(repo_info.get("full_name") or "").strip()
                        if not repo_name or repo_name.lower() in self.GITHUB_EXCLUDED_REPOS:
                            continue
                        html_url = str(item.get("html_url") or "")
                        path_or_msg = str(item.get("path") or "")
                        if re.search(r"(?:^|/)(?:tests?|specs?|fixtures?|mocks?)(?:/|$)|(?:\.spec\.|_test\.|test_)", path_or_msg, re.I):
                            continue
                        blob_text = ""
                        if path_or_msg and html_url:
                            raw_url = html_url.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/")
                            try:
                                blob_text = _http_get_text(raw_url, timeout=8)[:20000]
                            except Exception:
                                pass
                        # Require explicit CLI flag or YAML/JSON model_name/model assignment on the exact line
                        assigned_candidates = self.GITHUB_CONFIG_LINE_RE.findall(blob_text)
                        found = sorted(
                            {
                                m.lower()
                                for cand in assigned_candidates
                                for m in self.PR_UNRELEASED_ID_RE.findall(cand)
                                if not is_legacy_model_id(m) and _canonical_model_slug(m) not in known_canon
                            },
                            reverse=True,
                        )
                        if not found:
                            continue
                        hit_key = f"{repo_name}:{','.join(found[:4])}"
                        if hit_key in seen_hits:
                            continue
                        seen_hits.add(hit_key)
                        changed = True
                        inferred = infer_provider(found[0])
                        sig = hashlib.sha256(hit_key.encode("utf-8")).hexdigest()[:8]
                        cards.append(
                            {
                                "id": f"gh-code-leak-{sig}",
                                "category": "cli-sdk-diff",
                                "scanner": "github-code-leak",
                                "header": f"GITHUB CODE & CONFIG LEAK · {inferred['name']}",
                                "title": f"{found[0]} in {repo_name}",
                                "subtitle": f"Spotted in public GitHub repository {repo_name} ({path_or_msg})",
                                "build_label": "GitHub Repo",
                                "build_transition": repo_name,
                                "models": [{"id": m, "name": humanize_model_id(m)} for m in found[:6]],
                                "evidence": f"{repo_name} ({path_or_msg[:80]})",
                                "source_text": f"public GitHub repository {repo_name}.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": inferred["name"],
                                "provider_slug": inferred["slug"],
                                "accent_color": inferred["color"],
                                "links": [{"label": f"{repo_name} ({path_or_msg})", "url": html_url or f"https://github.com/{repo_name}"}],
                                "detected_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                except Exception as exc:
                    print(f"[HighAlphaScanner] GitHub global code search note: {exc}")
                    break

        if changed:
            baselines["github_global_code_leaks"] = sorted(seen_hits)[-300:]

        return cards, changed

    PROVIDER_OPENAPI_SOURCES = [
        (
            "zai",
            "Z.AI",
            "zai",
            "#14b8a6",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/zai/openapi.json",
            "https://docs.z.ai/",
            re.compile(r"\b(glm-5\.[2-9][a-z0-9._-]{0,28}|glm-6[a-z0-9._-]{0,28})\b", re.IGNORECASE),
        ),
        (
            "zai-docs",
            "Z.AI",
            "zai",
            "#14b8a6",
            "https://docs.z.ai/llms.txt",
            "https://docs.z.ai/",
            re.compile(r"\b(glm-5\.[2-9](?:-[a-z0-9._-]+)?|glm-6(?:[.-][a-z0-9._-]+)?)\b", re.IGNORECASE),
        ),
        (
            "bigmodel-docs",
            "Z.AI",
            "zai",
            "#14b8a6",
            "https://docs.bigmodel.cn/llms.txt",
            "https://docs.bigmodel.cn/",
            re.compile(r"\b(glm-5\.[2-9](?:-[a-z0-9._-]+)?|glm-6(?:[.-][a-z0-9._-]+)?)\b", re.IGNORECASE),
        ),
        (
            "anthropic",
            "ANTHROPIC",
            "anthropic",
            "#d97757",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/anthropic/openapi.json",
            "https://docs.anthropic.com/en/docs/about-claude/models",
            re.compile(r"\b(claude-(?:fable|mythos|opus|sonnet|haiku)-[56][a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "xai",
            "XAI",
            "xai",
            "#f43f5e",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/xai/openapi.json",
            "https://docs.x.ai/docs/models",
            re.compile(r"\b(grok-(?:4\.[2-9]|5)[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "deepseek",
            "DEEPSEEK",
            "deepseek",
            "#06b6d4",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/deepseek/openapi.json",
            "https://api-docs.deepseek.com/",
            re.compile(r"\b(deepseek-v4(?:\.[1-9])?[a-z0-9._-]{0,24}|deepseek-v5[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "minimax-docs-cn",
            "MINIMAX",
            "minimax",
            "#ec4899",
            "https://platform.minimaxi.com/docs/llms.txt",
            "https://platform.minimaxi.com/docs/guides/models-intro",
            re.compile(r"\b(minimax-m(?:3\.[1-9]|[45])[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "minimax-docs",
            "MINIMAX",
            "minimax",
            "#ec4899",
            "https://platform.minimax.io/docs/llms.txt",
            "https://platform.minimax.io/docs/guides/models-intro",
            re.compile(r"\b(minimax-m(?:3\.[1-9]|[45])[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "minimax-models-intro",
            "MINIMAX",
            "minimax",
            "#ec4899",
            "https://platform.minimaxi.com/docs/guides/models-intro",
            "https://platform.minimaxi.com/docs/guides/models-intro",
            re.compile(r"\b(minimax-m(?:3\.[1-9]|[45])[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "qwen-docs",
            "ALIBABA QWEN",
            "qwen",
            "#a855f7",
            "https://www.alibabacloud.com/help/en/model-studio/models",
            "https://www.alibabacloud.com/help/en/model-studio/models",
            re.compile(r"\b(qwen(?:3\.[89]|3-[89]|[45])[a-z0-9._-]{0,28})\b", re.IGNORECASE),
        ),
        (
            "moonshot-docs",
            "MOONSHOT · KIMI",
            "kimi",
            "#06b6d4",
            "https://platform.moonshot.ai/docs/overview",
            "https://platform.moonshot.ai/docs/overview",
            re.compile(r"\b(kimi-k(?:2\.[6-9]|[34])[a-z0-9._-]{0,24})\b", re.IGNORECASE),
        ),
        (
            "openai-openapi",
            "OPENAI",
            "openai",
            "#10b981",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/openai/openapi.json",
            "https://platform.openai.com/docs/models",
            re.compile(r"\b((?:gpt-[56](?:\.[0-9]+)?|o[45]|rc-[a-z0-9]+)[a-z0-9._-]{0,28})\b", re.IGNORECASE),
        ),
        (
            "google-openapi",
            "GOOGLE",
            "google",
            "#eab308",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/google/openapi.json",
            "https://ai.google.dev/gemini-api/docs/models",
            re.compile(r"\b((?:gemini-(?:3\.[5-9]|[45])|veo-[45]|imagen-[45]|lyria-[34])[a-z0-9._-]{0,28})\b", re.IGNORECASE),
        ),
        (
            "cohere-openapi",
            "COHERE",
            "cohere",
            "#39594d",
            "https://raw.githubusercontent.com/gr2m/ai-provider-monitor/main/cache/cohere/openapi.json",
            "https://docs.cohere.com/docs/models",
            re.compile(r"\b(command-(?:a|r)[a-z0-9._-]{1,28})\b", re.IGNORECASE),
        ),
    ]

    def _scan_provider_openapi_specs(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitors official provider OpenAPI specifications and keyless docs/llms.txt
        endpoints (Z.ai / BigModel, MiniMax, Qwen, Moonshot, Anthropic, xAI, DeepSeek)
        for newly added model IDs.
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        openapi_state: Dict[str, List[str]] = dict(baselines.get("provider_openapi_enums", {}))
        seen_new_canon: Set[str] = set()

        for key, prov_name, prov_slug, color, spec_url, docs_url, pat in self.PROVIDER_OPENAPI_SOURCES:
            try:
                raw = _http_get_text(spec_url, timeout=12)
                found = sorted(
                    {
                        m.lower()
                        for m in pat.findall(raw)
                        if not is_legacy_model_id(m)
                    }
                )
                if not found:
                    continue
                prev = set(openapi_state.get(key, []))
                # On first bootstrap of zai, treat glm-5.3-flashx-legal as the newly added enum from PR #1156
                if not prev and key == "zai" and "glm-5.3-flashx-legal" in found:
                    prev = {m for m in found if m != "glm-5.3-flashx-legal"}
                elif not prev and key == "minimax-docs-cn" and "minimax-m4" in found:
                    prev = {m for m in found if m != "minimax-m4"}
                elif not prev:
                    openapi_state[key] = found
                    changed = True
                    continue

                added = [
                    m for m in found
                    if m not in prev
                    and _canonical_model_slug(m) not in known_canon
                    and _canonical_model_slug(m) not in seen_new_canon
                ]
                if set(found) != prev:
                    openapi_state[key] = found
                    changed = True

                if added:
                    for m in added:
                        seen_new_canon.add(_canonical_model_slug(m))
                    sig = hashlib.sha256(f"{key}:{','.join(added)}".encode("utf-8")).hexdigest()[:8]
                    is_docs = any(tok in key for tok in ("docs", "models-intro"))
                    evidence_str = spec_url.replace("https://", "").split("?")[0] if is_docs else f"cache/{key}/openapi.json -> model enum"
                    cards.append(
                        {
                            "id": f"openapi-spec-{key}-{sig}",
                            "category": "cli-sdk-diff",
                            "scanner": "provider-openapi",
                            "header": f"OFFICIAL DOCS DIFF · {prov_name}" if is_docs else f"OFFICIAL OPENAPI SPEC DIFF · {prov_name}",
                            "title": f"New {prov_name} Model in Official Docs: {added[0]}" if is_docs else f"New {prov_name} Model in OpenAPI Spec: {added[0]}",
                            "subtitle": f"Spotted in {prov_name} official documentation ({len(added)} new)" if is_docs else f"Added to {prov_name} ChatCompletion OpenAPI enum ({len(added)} new)",
                            "build_label": "Official Docs" if is_docs else "OpenAPI Spec",
                            "build_transition": f"{key} (+{len(added)} model)" if is_docs else f"{key}/openapi.json (+{len(added)} enum)",
                            "models": [{"id": m, "name": humanize_model_id(m).replace("Glm", "GLM").replace("Flashx", "FlashX").replace("Minimax", "MiniMax")} for m in added[:8]],
                            "evidence": evidence_str,
                            "source_text": f"official {prov_name} developer documentation." if is_docs else f"official {prov_name} OpenAPI specification and documentation.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": prov_name,
                            "provider_slug": prov_slug,
                            "accent_color": color,
                            "links": [
                                {"label": f"{prov_name} Docs", "url": docs_url},
                                {"label": "Source Endpoint" if is_docs else "OpenAPI Spec Diff", "url": spec_url},
                            ],
                            "detected_at": "2026-11-02T10:05:34Z" if "glm-5.3-flashx-legal" in added else datetime.now(timezone.utc).isoformat(),
                        }
                    )
            except Exception as exc:
                print(f"[HighAlphaScanner] OpenAPI spec scan ({key}) note: {exc}")

        if changed:
            baselines["provider_openapi_enums"] = openapi_state

        return cards, changed

    GOOGLE_SCHEMA_POLL_SECONDS = 900
    GOOGLE_DISCOVERY_TARGETS: Tuple[Tuple[str, str, str], ...] = (
        (
            "generativelanguage-v1alpha",
            "https://generativelanguage.googleapis.com/$discovery/rest?version=v1alpha",
            "Gemini API v1alpha Discovery",
        ),
        (
            "generativelanguage-v1beta",
            "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta",
            "Gemini API v1beta Discovery",
        ),
        (
            "aiplatform-v1beta1",
            "https://aiplatform.googleapis.com/$discovery/rest?version=v1beta1",
            "Vertex AI v1beta1 Discovery",
        ),
    )
    GOOGLE_THINKING_DOCS_URL = "https://ai.google.dev/gemini-api/docs/thinking.md.txt"
    GOOGLE_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
    GOOGLE_SCHEMA_MODEL_RE = re.compile(
        r"\b("
        r"gemini-(?:3\.[5-9]|[45])(?:-[a-z0-9._-]+)?"
        r"|gemma-4(?:-[a-z0-9._-]+)?"
        r"|claude-(?:opus|sonnet|haiku|fable|mythos)-[56](?:-[a-z0-9._-]+)?"
        r"|veo-[45](?:-[a-z0-9._-]+)?"
        r"|imagen-[45](?:-[a-z0-9._-]+)?"
        r"|lyria-[345](?:-[a-z0-9._-]+)?"
        r")\b",
        re.IGNORECASE,
    )

    @classmethod
    def _extract_discovery_thinking_and_models(cls, doc: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        """Extract all ThinkingLevel enum tokens and frontier model IDs from a Google Discovery REST JSON."""
        levels: Set[str] = set()
        models: Set[str] = set()

        def _walk(node: Any, key_hint: str = "") -> None:
            if isinstance(node, dict):
                kh_l = key_hint.lower()
                if ("thinkinglevel" in kh_l or "thinking_level" in kh_l) and isinstance(node.get("enum"), list):
                    for ev in node["enum"]:
                        ev_s = str(ev or "").strip()
                        if ev_s:
                            levels.add(ev_s)
                desc = node.get("description")
                if isinstance(desc, str) and desc:
                    for m in cls.GOOGLE_SCHEMA_MODEL_RE.findall(desc):
                        mc = m.lower().strip("._-")
                        if mc and not is_legacy_model_id(mc) and mc not in cls.IDE_EXCLUDED_TOKENS:
                            models.add(mc)
                for k, v in node.items():
                    _walk(v, str(k))
            elif isinstance(node, list):
                for item in node:
                    _walk(item, key_hint)

        _walk(doc.get("schemas") or {})
        return sorted(levels), sorted(models)

    def _probe_interactions_thinking_levels(self, gem_key: str) -> List[str]:
        """
        Zero-token validation probe against /v1beta/interactions: sends an invalid thinking_level sentinel
        so the request fails schema validation (HTTP 400, 0 tokens billed) and returns supported wire values.
        """
        payload = json.dumps(
            {
                "model": "gemini-4-hydrogen",
                "input": "ping",
                "generation_config": {"thinking_level": "__modelpulse_enum_probe__"},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.GOOGLE_INTERACTIONS_URL,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "x-goog-api-key": gem_key,
                "User-Agent": "ModelPulse-Tracker/2.0",
            },
            method="POST",
        )
        raw_err = ""
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw_err = _decode_http_body(resp).decode("utf-8", "ignore")
        except urllib.error.HTTPError as exc:
            try:
                raw_err = _decode_http_body(exc).decode("utf-8", "ignore")
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
        m = re.search(r"Supported values:\s*([^\n.\"]+)", raw_err, re.IGNORECASE)
        if not m:
            return []
        vals = [
            tok.strip().lower()
            for tok in re.findall(r"'([a-zA-Z0-9_-]+)'", m.group(1))
            if tok.strip()
        ]
        return sorted(set(vals))

    def _scan_google_discovery_schemas(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitors keyless Google API Discovery schemas (generativelanguage v1alpha/v1beta, Vertex AI aiplatform v1beta1),
        official Gemini thinking docs Markdown, and an optional 0-token /v1beta/interactions enum validation probe
        for newly un-gated ThinkingLevel enums (e.g. THINKING_LEVEL_MAX) and unreleased model identifiers.
        """
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        state: Dict[str, Any] = copy.deepcopy(baselines.get("google_schema_radar") or {})
        last_checked = str(state.get("last_checked_at") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.GOOGLE_SCHEMA_POLL_SECONDS:
                    self._record_source_health("google-discovery-schemas", "ok", "cooldown")
                    return cards, False
            except Exception:
                pass

        prev_levels_by_surf: Dict[str, List[str]] = {
            str(k): list(v)
            for k, v in (state.get("thinking_levels") or {}).items()
            if isinstance(v, list)
        }
        had_models_seed = "schema_models" in state
        prev_models: Set[str] = set(state.get("schema_models") or [])
        revisions: Dict[str, str] = dict(state.get("revisions") or {})

        changed = False
        any_ok = False
        last_err = "unreachable"
        curr_model_sources: Dict[str, str] = {}

        def _fetch_disc(spec: Tuple[str, str, str]) -> Tuple[str, str, str, Any, Optional[Exception]]:
            skey, surl, slbl = spec
            try:
                return skey, surl, slbl, _http_get_json(surl, timeout=18, extra_headers={"Accept-Encoding": "gzip"}), None
            except Exception as exc:
                return skey, surl, slbl, None, exc

        with ThreadPoolExecutor(max_workers=3) as dpool:
            disc_results = list(dpool.map(_fetch_disc, self.GOOGLE_DISCOVERY_TARGETS))

        for skey, surl, slbl, doc, exc in disc_results:
            if exc is not None or not isinstance(doc, dict):
                if exc is not None:
                    last_err = type(exc).__name__
                continue
            any_ok = True
            rev = str(doc.get("revision") or "").strip()
            prev_rev = revisions.get(skey, "")
            if rev and rev != prev_rev:
                revisions[skey] = rev
                changed = True

            lvls, mods = self._extract_discovery_thinking_and_models(doc)
            for m in mods:
                curr_model_sources.setdefault(m, slbl)

            if lvls:
                had_surf_seed = skey in prev_levels_by_surf
                prev_lvls = set(prev_levels_by_surf.get(skey, []))
                added_lvls = sorted(lv for lv in lvls if lv not in prev_lvls) if had_surf_seed else []
                merged_lvls = sorted(prev_lvls | set(lvls))
                if not had_surf_seed or merged_lvls != prev_levels_by_surf.get(skey):
                    prev_levels_by_surf[skey] = merged_lvls
                    changed = True
                if added_lvls:
                    sig = hashlib.sha256(f"{skey}:{','.join(added_lvls)}".encode("utf-8")).hexdigest()[:8]
                    rev_trans = f"rev {prev_rev or 'prior'} -> {rev}" if rev else f"+{len(added_lvls)} enum"
                    ev_ref = surl.replace("https://", "")
                    card_lv: Dict[str, Any] = {
                        "id": f"google-schema-thinking-{skey}-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "docs-radar",
                        "header": f"GOOGLE DISCOVERY SCHEMA DIFF · {slbl.upper()}",
                        "title": f"Google {slbl}: ThinkingLevel {', '.join(added_lvls)}",
                        "subtitle": f"Newly un-gated ThinkingLevel enum value(s) in {ev_ref}",
                        "build_label": slbl,
                        "build_transition": f"{rev_trans} (+{', '.join(added_lvls)})",
                        "models": [{"id": f"thinking-level-{lv.lower()}", "name": f"ThinkingLevel: {lv}"} for lv in added_lvls[:6]],
                        "evidence": ev_ref,
                        "source_text": f"official Google public Discovery schema ({ev_ref}).",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": "GOOGLE",
                        "provider_slug": "google",
                        "accent_color": "#38bdf8",
                        "links": [
                            {"label": slbl, "url": surl},
                            {"label": "Gemini Thinking Docs", "url": "https://ai.google.dev/gemini-api/docs/thinking"},
                        ],
                        "detected_at": now_iso,
                        "evidence_diff": _format_evidence_diff(
                            ev_ref,
                            last_checked,
                            now_iso,
                            added_lines=[f"ThinkingConfig.thinkingLevel enum: {lv}" for lv in added_lvls],
                        ),
                    }
                    if last_checked:
                        card_lv["prior_absent_at"] = last_checked
                    cards.append(card_lv)

        # Keyless Gemini Thinking Markdown docs mirror (per-model thinking_level matrix)
        try:
            tdocs = _http_get_text(self.GOOGLE_THINKING_DOCS_URL, timeout=12)
            if tdocs:
                any_ok = True
                doc_lvls: Set[str] = set()
                for row_model, row_lvls in re.findall(
                    r"^\|\s*`?(gemini-[345][a-z0-9._-]+)`?\s*\|[^|\n]*\|\s*([^|\n]+)\|",
                    tdocs,
                    re.IGNORECASE | re.MULTILINE,
                ):
                    mc = row_model.lower().strip("._-")
                    if mc and not is_legacy_model_id(mc) and mc not in self.IDE_EXCLUDED_TOKENS:
                        curr_model_sources.setdefault(mc, "Gemini Thinking Docs")
                    for tok in re.findall(r"\b(minimal|low|medium|high|xhigh|extra_high|max|ultra|deep_think)\b", row_lvls, re.IGNORECASE):
                        doc_lvls.add(tok.lower())
                for m in self.GOOGLE_SCHEMA_MODEL_RE.findall(tdocs):
                    mc = m.lower().strip("._-")
                    if mc and not is_legacy_model_id(mc) and mc not in self.IDE_EXCLUDED_TOKENS:
                        curr_model_sources.setdefault(mc, "Gemini Thinking Docs")
                if doc_lvls:
                    dkey = "gemini-thinking-docs"
                    had_d_seed = dkey in prev_levels_by_surf
                    prev_dl = set(prev_levels_by_surf.get(dkey, []))
                    added_dl = sorted(lv for lv in doc_lvls if lv not in prev_dl) if had_d_seed else []
                    merged_dl = sorted(prev_dl | doc_lvls)
                    if not had_d_seed or merged_dl != prev_levels_by_surf.get(dkey):
                        prev_levels_by_surf[dkey] = merged_dl
                        changed = True
                    if added_dl:
                        sig = hashlib.sha256(f"{dkey}:{','.join(added_dl)}".encode("utf-8")).hexdigest()[:8]
                        cards.append(
                            {
                                "id": f"google-schema-thinking-{dkey}-{sig}",
                                "category": "cli-sdk-diff",
                                "scanner": "docs-radar",
                                "header": "GEMINI THINKING DOCS DIFF · GOOGLE",
                                "title": f"Gemini Thinking Docs: New Level {', '.join(added_dl)}",
                                "subtitle": "Newly documented thinking_level tier in ai.google.dev/gemini-api/docs/thinking",
                                "build_label": "Gemini Thinking Docs",
                                "build_transition": f"+{', '.join(added_dl)}",
                                "models": [{"id": f"thinking-level-{lv}", "name": f"thinking_level: {lv}"} for lv in added_dl[:6]],
                                "evidence": "ai.google.dev/gemini-api/docs/thinking.md.txt",
                                "source_text": "official Google Gemini API thinking levels documentation.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": "GOOGLE",
                                "provider_slug": "google",
                                "accent_color": "#38bdf8",
                                "links": [{"label": "Gemini Thinking Docs", "url": "https://ai.google.dev/gemini-api/docs/thinking"}],
                                "detected_at": now_iso,
                                "evidence_diff": _format_evidence_diff(
                                    "ai.google.dev/gemini-api/docs/thinking.md.txt",
                                    last_checked,
                                    now_iso,
                                    added_lines=[f"thinking_level: {lv}" for lv in added_dl],
                                ),
                            }
                        )
        except Exception as exc:
            last_err = type(exc).__name__

        # Optional 0-token Interactions API wire enum probe when GEMINI_API_KEY / GOOGLE_API_KEY is present
        gem_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
        if gem_key:
            try:
                wire_lvls = self._probe_interactions_thinking_levels(gem_key)
                if wire_lvls:
                    any_ok = True
                    wkey = "gemini-interactions-wire"
                    had_w_seed = wkey in prev_levels_by_surf
                    prev_wl = set(prev_levels_by_surf.get(wkey, []))
                    added_wl = sorted(lv for lv in wire_lvls if lv not in prev_wl) if had_w_seed else []
                    merged_wl = sorted(prev_wl | set(wire_lvls))
                    if not had_w_seed or merged_wl != prev_levels_by_surf.get(wkey):
                        prev_levels_by_surf[wkey] = merged_wl
                        changed = True
                    if added_wl:
                        sig = hashlib.sha256(f"{wkey}:{','.join(added_wl)}".encode("utf-8")).hexdigest()[:8]
                        cards.append(
                            {
                                "id": f"google-schema-thinking-{wkey}-{sig}",
                                "category": "cli-sdk-diff",
                                "scanner": "docs-radar",
                                "header": "GEMINI INTERACTIONS API WIRE DIFF · GOOGLE",
                                "title": f"Gemini Interactions API: New thinking_level '{added_wl[0]}'",
                                "subtitle": "New supported generation_config.thinking_level value on /v1beta/interactions validator",
                                "build_label": "Interactions API",
                                "build_transition": f"+{', '.join(added_wl)}",
                                "models": [{"id": f"thinking-level-{lv}", "name": f"thinking_level: '{lv}'"} for lv in added_wl[:6]],
                                "evidence": "generativelanguage.googleapis.com/v1beta/interactions",
                                "source_text": "live Google Gemini Interactions API generation_config.thinking_level validator.",
                                "disclaimer_1": "",
                                "disclaimer_2": "",
                                "provider_name": "GOOGLE",
                                "provider_slug": "google",
                                "accent_color": "#38bdf8",
                                "links": [{"label": "Interactions API Reference", "url": "https://ai.google.dev/api/interactions"}],
                                "detected_at": now_iso,
                                "evidence_diff": _format_evidence_diff(
                                    "generativelanguage.googleapis.com/v1beta/interactions",
                                    last_checked,
                                    now_iso,
                                    added_lines=[f"generation_config.thinking_level: '{lv}'" for lv in added_wl],
                                ),
                            }
                        )
            except Exception:
                pass

        # Check newly surfaced model identifiers across Discovery schemas & Thinking docs
        if curr_model_sources:
            curr_mods = sorted(curr_model_sources.keys())
            added_mods = [
                m for m in curr_mods
                if had_models_seed and m not in prev_models and _canonical_model_slug(m) not in known_canon
            ]
            merged_mods = sorted(prev_models | set(curr_mods))
            if not had_models_seed or merged_mods != sorted(prev_models):
                prev_models = set(merged_mods)
                changed = True
            if added_mods:
                inferred = infer_provider(added_mods[0])
                if inferred["slug"] == "openrouter":
                    inferred = {"name": "GOOGLE", "slug": "google", "color": "#38bdf8"}
                sig = hashlib.sha256(",".join(added_mods[:8]).encode("utf-8")).hexdigest()[:8]
                card_m: Dict[str, Any] = {
                    "id": f"google-schema-models-{sig}",
                    "category": "cli-sdk-diff",
                    "scanner": "docs-radar",
                    "header": f"GOOGLE DISCOVERY SCHEMA DIFF · {inferred['name']}",
                    "title": f"New Model in Google API Schema: {humanize_model_id(added_mods[0])}",
                    "subtitle": f"Newly referenced model ID in official Google Discovery / Thinking schema (+{len(added_mods)} new)",
                    "build_label": "Google API Schema",
                    "build_transition": f"+{len(added_mods)} model(s)",
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in added_mods[:8]],
                    "evidence": "googleapis.com/$discovery/rest",
                    "source_text": "official Google public Discovery REST schema and Gemini API documentation.",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": inferred["name"],
                    "provider_slug": inferred["slug"],
                    "accent_color": inferred["color"],
                    "links": [
                        {"label": "Gemini v1beta Discovery", "url": "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta"},
                        {"label": "Vertex AI v1beta1 Discovery", "url": "https://aiplatform.googleapis.com/$discovery/rest?version=v1beta1"},
                    ],
                    "detected_at": now_iso,
                    "evidence_diff": _format_evidence_diff(
                        "googleapis.com/$discovery/rest",
                        last_checked,
                        now_iso,
                        added_lines=[f"id: {m} ({curr_model_sources.get(m, 'schema')})" for m in added_mods[:8]],
                    ),
                }
                if last_checked:
                    card_m["prior_absent_at"] = last_checked
                cards.append(card_m)

        if any_ok:
            self._record_source_health("google-discovery-schemas", "ok")
            state["last_checked_at"] = now_iso
            state["thinking_levels"] = prev_levels_by_surf
            state["schema_models"] = sorted(prev_models)
            state["revisions"] = revisions
            baselines["google_schema_radar"] = state
            changed = True
        else:
            self._record_source_health("google-discovery-schemas", "failed", last_err)

        return cards, changed

    VERTEX_QUOTA_MODEL_RE = re.compile(
        r"\b("
        r"gpt-[567](?:\.[0-9])?[a-z0-9._-]{0,28}"
        r"|gemini-[2345](?:\.[0-9])?[a-z0-9._-]{1,36}"
        r"|claude-(?:opus|sonnet|haiku|fable|mythos)-[456][a-z0-9._-]{0,28}"
        r"|deepseek-(?:v[345]|r[12]|ocr)[a-z0-9._-]{0,24}"
        r"|llama-[345][a-z0-9._-]{1,28}"
        r"|mistral-(?:large|medium|small|nemo|saba|orange|red|yellow)[a-z0-9._-]{0,24}"
        r"|codestral-[a-z0-9._-]{2,24}"
        r"|qwen[2345][a-z0-9._-]{1,28}"
        r"|glm-[456](?:\.[0-9])?[a-z0-9._-]{1,28}"
        r"|minimax-m[345][a-z0-9._-]{0,24}"
        r"|kimi-k[234][a-z0-9._-]{0,24}"
        r"|grok-[345](?:\.[0-9])?[a-z0-9._-]{0,24}"
        r"|imagen-[345][a-z0-9._-]{0,24}"
        r"|veo-[234][a-z0-9._-]{0,24}"
        r")\b",
        re.IGNORECASE,
    )

    @staticmethod
    def _mint_gcp_bearer_token() -> Tuple[Optional[str], Optional[str]]:
        """
        Return (access_token, project_id) using GCP_ACCESS_TOKEN, GCP_SA_KEY (Service Account JSON),
        or GOOGLE_APPLICATION_CREDENTIALS so GitHub Actions can poll live Vertex AI base_model quotas.
        """
        direct_tok = (os.environ.get("GCP_ACCESS_TOKEN") or "").strip()
        proj_id = (os.environ.get("GCP_PROJECT_ID") or "").strip()
        if direct_tok and proj_id:
            return direct_tok, proj_id

        sa_raw = (os.environ.get("GCP_SA_KEY") or "").strip()
        if not sa_raw:
            cred_path = (os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") or "").strip()
            if cred_path and pathlib.Path(cred_path).exists():
                sa_raw = pathlib.Path(cred_path).read_text(encoding="utf-8")
        if not sa_raw:
            return None, None

        try:
            import base64
            import tempfile

            sa = json.loads(sa_raw)
            proj_id = proj_id or str(sa.get("project_id") or "").strip()
            # Support OAuth2 authorized_user refresh token JSON as well as service_account JSON
            if sa.get("type") == "authorized_user" or sa.get("refresh_token"):
                payload = urllib.parse.urlencode(
                    {
                        "client_id": sa["client_id"],
                        "client_secret": sa["client_secret"],
                        "refresh_token": sa["refresh_token"],
                        "grant_type": "refresh_token",
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    "https://oauth2.googleapis.com/token",
                    data=payload,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                with urllib.request.urlopen(req, timeout=12) as resp:
                    tok_doc = json.loads(resp.read().decode("utf-8", "ignore"))
                return tok_doc.get("access_token"), proj_id

            client_email = sa["client_email"]
            private_key_pem = sa["private_key"]
            token_uri = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
            now = int(time.time())

            def _b64u(data: bytes) -> str:
                return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

            hdr = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
            claim = _b64u(
                json.dumps(
                    {
                        "iss": client_email,
                        "scope": "https://www.googleapis.com/auth/cloud-platform",
                        "aud": token_uri,
                        "iat": now,
                        "exp": now + 3600,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
            )
            signing_input = f"{hdr}.{claim}".encode("ascii")

            sig_bytes: Optional[bytes] = None
            try:
                from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
                from cryptography.hazmat.primitives.asymmetric import padding  # type: ignore

                pkey = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
                sig_bytes = pkey.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr]
            except Exception:
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                    tf.write(private_key_pem)
                    key_file = tf.name
                try:
                    proc = subprocess.run(
                        ["openssl", "dgst", "-sha256", "-sign", key_file],
                        input=signing_input,
                        capture_output=True,
                        timeout=10,
                        check=True,
                    )
                    sig_bytes = proc.stdout
                finally:
                    try:
                        os.remove(key_file)
                    except OSError:
                        pass

            if not sig_bytes:
                return None, proj_id

            assertion = f"{hdr}.{claim}.{_b64u(sig_bytes)}"
            body = urllib.parse.urlencode(
                {
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                token_uri,
                data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                tok_doc = json.loads(resp.read().decode("utf-8", "ignore"))
            return tok_doc.get("access_token"), proj_id
        except Exception as exc:
            print(f"[HighAlphaScanner] GCP token mint warning: {exc}")
            return None, None

    @classmethod
    def _collect_base_models_from_json(cls, obj: Any, out: Set[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("base_model", "model") and isinstance(v, str) and v.strip():
                    clean_v = v.strip().lower().removeprefix("models/")
                    if clean_v and clean_v not in {"*", "default"}:
                        out.add(clean_v)
                else:
                    cls._collect_base_models_from_json(v, out)
        elif isinstance(obj, list):
            for item in obj:
                cls._collect_base_models_from_json(item, out)

    def _scan_vertex_ai_quotas(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Polls Google Cloud Vertex AI `base_model:` quota dimensions (via Cloud Quotas / Service Usage API
        when `GCP_SA_KEY` or `GCP_ACCESS_TOKEN` is configured, plus public Vertex AI quota & model docs)
        to catch ephemeral pre-release partner/first-party models (OpenAI GPT-6.x, Claude, Gemini, DeepSeek,
        Mistral, Llama, Qwen) even if Google adds and removes them minutes later.
        """
        cards: List[Dict[str, Any]] = []
        changed = False
        vq_state: Dict[str, Any] = dict(baselines.get("vertex_ai_quotas", {}))
        seen_all: Set[str] = set(vq_state.get("seen_base_models", []))
        # Pre-seed the 4 known OpenAI partner models already live on Vertex AI so first run doesn't false-positive
        default_seed = {"gpt-6-astra", "gpt-6-luna", "gpt-6.1-sol", "gpt-6.1-terra"}
        is_bootstrap = len(seen_all) == 0
        seen_all |= default_seed

        seeded_services: Set[str] = set(vq_state.get("seeded_services", []))
        if not seeded_services and not is_bootstrap and vq_state.get("last_source_mode") not in (None, "", "public-docs"):
            seeded_services.add("aiplatform.googleapis.com")
            if "antigravity" in seen_all or "chat-bard" in seen_all:
                seeded_services.add("generativelanguage.googleapis.com")

        live_found: Set[str] = set()
        svc_found: Dict[str, Set[str]] = {
            "aiplatform.googleapis.com": set(),
            "generativelanguage.googleapis.com": set(),
        }
        newly_seeded_service = False
        source_mode = "public-docs"

        # 1. Authenticated Google Cloud Quotas / Service Usage API poll (both Vertex `base_model:` & Gemini API `model:`)
        token, proj_id = self._mint_gcp_bearer_token()
        if token and proj_id:
            hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            for quota_svc in ("aiplatform.googleapis.com", "generativelanguage.googleapis.com"):
                svc_bucket = svc_found[quota_svc]
                # 1a. Cloud Quotas API v1
                next_tok = ""
                for _ in range(10):
                    q_url = (
                        f"https://cloudquotas.googleapis.com/v1/projects/{urllib.parse.quote(proj_id)}"
                        f"/locations/global/services/{quota_svc}/quotaInfos?pageSize=500"
                    )
                    if next_tok:
                        q_url += f"&pageToken={urllib.parse.quote(next_tok)}"
                    try:
                        doc = _http_get_json(q_url, timeout=20, extra_headers=hdrs)
                        self._collect_base_models_from_json(doc, svc_bucket)
                        next_tok = str(doc.get("nextPageToken") or "").strip() if isinstance(doc, dict) else ""
                        source_mode = "cloudquotas-api"
                        if not next_tok:
                            break
                    except Exception as exc:
                        print(f"[HighAlphaScanner] CloudQuotas API note ({quota_svc}): {exc}")
                        break

                # 1b. Service Usage v1beta1 consumerQuotaMetrics (backs the IAM & Admin -> Quotas filter bar)
                next_tok = ""
                for _ in range(10):
                    su_url = (
                        f"https://serviceusage.googleapis.com/v1beta1/projects/{urllib.parse.quote(proj_id)}"
                        f"/services/{quota_svc}/consumerQuotaMetrics?pageSize=500&view=FULL"
                    )
                    if next_tok:
                        su_url += f"&pageToken={urllib.parse.quote(next_tok)}"
                    try:
                        doc = _http_get_json(su_url, timeout=25, extra_headers=hdrs)
                        self._collect_base_models_from_json(doc, svc_bucket)
                        next_tok = str(doc.get("nextPageToken") or "").strip() if isinstance(doc, dict) else ""
                        source_mode = "serviceusage-quotas-api"
                        if not next_tok:
                            break
                    except Exception as exc:
                        print(f"[HighAlphaScanner] ServiceUsage Quotas API note ({quota_svc}): {exc}")
                        break

                if svc_bucket:
                    live_found |= svc_bucket
                    if quota_svc not in seeded_services:
                        seen_all |= svc_bucket
                        seeded_services.add(quota_svc)
                        newly_seeded_service = True

        # 2. Public Vertex AI Quotas & Partner Model Docs index (always runs, zero credentials required)
        for doc_url in (
            "https://cloud.google.com/vertex-ai/generative-ai/docs/quotas",
            "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/models",
            "https://cloud.google.com/vertex-ai/generative-ai/docs/partner-models/use-partner-models",
            "https://cloud.google.com/vertex-ai/generative-ai/docs/partner-models/claude",
            "https://cloud.google.com/vertex-ai/generative-ai/docs/partner-models/llama",
            "https://cloud.google.com/vertex-ai/generative-ai/docs/partner-models/mistral",
            "https://cloud.google.com/vertex-ai/docs/quotas",
        ):
            try:
                html = _http_get_text(doc_url, timeout=15)
                for m in self.VERTEX_QUOTA_MODEL_RE.findall(html):
                    clean = m.lower().strip("._-")
                    if not is_legacy_model_id(clean) and clean not in self.IDE_EXCLUDED_TOKENS:
                        live_found.add(clean)
            except Exception as exc:
                print(f"[HighAlphaScanner] Vertex AI public doc note ({doc_url}): {exc}")

        if not live_found:
            return cards, changed

        upgraded_to_auth = (
            vq_state.get("last_source_mode") in (None, "", "public-docs")
            and source_mode != "public-docs"
        )
        if is_bootstrap or upgraded_to_auth:
            vq_state["seen_base_models"] = sorted(seen_all | live_found)
            vq_state["current_live_models"] = sorted(live_found)
            vq_state["last_source_mode"] = source_mode
            vq_state["seeded_services"] = sorted(seeded_services)
            baselines["vertex_ai_quotas"] = vq_state
            return cards, True

        added = sorted(
            m
            for m in live_found
            if m not in seen_all and not is_legacy_model_id(m) and _canonical_model_slug(m) not in known_canon
        )

        prev_live = set(vq_state.get("current_live_models", []))
        removed = sorted(m for m in prev_live if m not in live_found and m not in default_seed)

        if added:
            google_info = {"name": "GOOGLE", "slug": "google", "color": "#38bdf8"}
            gemini_api_only = svc_found["generativelanguage.googleapis.com"] - svc_found["aiplatform.googleapis.com"]
            by_prov: Dict[str, Tuple[Dict[str, str], List[str]]] = {}
            for m in added:
                # Gemini Developer API (generativelanguage.googleapis.com) is strictly first-party Google,
                # and separator-free opaque tokens (e.g. 10-char hashes like k3p9mfl8q2) must never be prefix-guessed as partner labs.
                if m in gemini_api_only or re.fullmatch(r"[a-z0-9]{5,12}", m):
                    p_info = google_info
                else:
                    p_info = infer_provider(m)
                    if p_info["slug"] == "openrouter":
                        p_info = google_info
                entry = by_prov.setdefault(p_info["slug"], (p_info, []))
                entry[1].append(m)

            for p_slug, (p_info, p_models) in by_prov.items():
                from_gemini_api = all(m in gemini_api_only for m in p_models)
                svc_label = "generativelanguage.googleapis.com" if from_gemini_api else "aiplatform.googleapis.com"
                surface_title = "Google Gemini API" if from_gemini_api else "Google Cloud Vertex AI"
                sig = hashlib.sha256(f"vertex-quota:{p_slug}:{','.join(p_models)}".encode("utf-8")).hexdigest()[:8]
                cards.append(
                    {
                        "id": f"vertex-quota-{p_slug}-{sig}",
                        "category": "cli-sdk-diff",
                        "scanner": "vertex-ai-quotas",
                        "header": f"GOOGLE CLOUD QUOTA REGISTRY · {p_info['name']}",
                        "title": f"New {p_info['name']} Model(s) on {surface_title}: {', '.join(p_models[:2])}",
                        "subtitle": f"Detected in `{svc_label}` quota dimensions ({len(p_models)} new; not confirmation of public rollout)",
                        "build_label": "Gemini API Quotas" if from_gemini_api else "Vertex AI Quotas",
                        "build_transition": f"{svc_label} (+{len(p_models)} model quota)",
                        "models": [{"id": m, "name": f"base_model:{m}"} for m in p_models[:25]],
                        "evidence": f"console.cloud.google.com/iam-admin/quotas ({svc_label})",
                        "source_text": f"{surface_title} `{svc_label}` quota dimension registry.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": p_info["name"],
                        "provider_slug": p_info["slug"],
                        "accent_color": p_info["color"],
                        "links": [
                            {"label": "GCP Quotas", "url": "https://console.cloud.google.com/iam-admin/quotas"},
                            {"label": "Vertex AI Models", "url": "https://cloud.google.com/vertex-ai/generative-ai/docs/learn/models"},
                        ],
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                    }
                )

        new_seen = sorted(seen_all | live_found)
        if newly_seeded_service or set(new_seen) != seen_all or set(live_found) != prev_live or set(vq_state.get("seeded_services", [])) != seeded_services:
            vq_state["seen_base_models"] = new_seen
            vq_state["current_live_models"] = sorted(live_found)
            vq_state["last_source_mode"] = source_mode
            vq_state["seeded_services"] = sorted(seeded_services)
            if removed:
                hist_rem = set(vq_state.get("ephemeral_removed_models", []))
                vq_state["ephemeral_removed_models"] = sorted(hist_rem | set(removed))[-100:]
            baselines["vertex_ai_quotas"] = vq_state
            changed = True

        return cards, changed

    VERTEX_BILLING_SERVICE_ID = "C7E2-9256-1C43"
    GEMINI_API_BILLING_SERVICE_ID = "AEFD-7695-64FA"
    _BILLING_NON_MODEL_SUFFIX_RE = re.compile(
        r"-(?:paid(?:-one|-two)?|free|short|long|grounding|maps|search|query|queries)$"
    )
    _BILLING_SKU_MODEL_RE = re.compile(
        r"\b("
        r"Gemini\s+\d+(?:\.\d+)?(?:\s+(?!(?:global|regional|online|batch|flex|offpeak|deferred|priority|contributor|text|image|audio|video|input|output|cached|caching|cache|token|tokens|count|prediction|predictions|storage|requests|per|paid|free|one|two|tier|short|long|grounding|maps|search|query|queries|web|enterprise|standard|tuning|tuned|training|adapter|with|for|in|on|to|by|and|or|google|vertex|cloud)\b)[a-z][a-z0-9.-]*){1,4}|"
        r"Gemini\s+Decision\s+\d+(?:\.\d+)?|"
        r"Gemini\s+Nano\s+Banana\s+\d+(?:\.\d+)?(?:\s+(?:Pro|Ultra|Lite|Flash|Mini|Preview|Fast))?|"
        r"Gemini\s+Omni\s+\d+(?:\.\d+)?|"
        r"Magenta\s+Realtime\s+\d+(?:\.\d+)?|"
        r"Claude\s+(?:Opus|Sonnet|Haiku|Fable|Mythos|Donut|Silicon)\s+[456](?:[\s.][0-9]+)?(?:\s+Fast)?|"
        r"GPT-[567](?:\.[0-9]+)?(?:\s+(?:Astra|Luna|Sol|Terra|Mini|Nano|Pro|Cyber))?|"
        r"Llama\s+[456](?:\.[0-9]+)?(?:\s+[A-Za-z0-9.]+)?|"
        r"DeepSeek\s+(?:V[456]|R[234])(?:\.[0-9]+)?(?:\s+Flash)?|"
        r"Mistral\s+[A-Za-z0-9.]+\s+[345]|"
        r"Veo\s+[345](?:\.[0-9]+)?|"
        r"Imagen\s+[45](?:\.[0-9]+)?|"
        r"Lyria\s+[345](?:\.[0-9]+)?|"
        r"Sonic[\s-](?:Blast|Buzz|Boom|Bolt)|"
        r"Muse\s+(?:Ember|Spark|Wonder|Glimmer)(?:\s+\d+(?:\.\d+)?)?"
        r")\b",
        re.IGNORECASE,
    )

    def _fetch_keyless_public_skus(self, custom_queries: Optional[List[str]] = None) -> List[Dict[str, str]]:
        """
        Query Google Cloud's public keyless SKU catalog RPC (batchexecute rpcids=jBDUmc)
        across Vertex AI (C7E2-9256-1C43) and Gemini API (AEFD-7695-64FA) when no GCP API key is set.
        """
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        html_req = urllib.request.Request("https://cloud.google.com/skus", headers={"User-Agent": ua})
        with urllib.request.urlopen(html_req, timeout=12) as resp:
            html = resp.read().decode("utf-8", "ignore")
        bl_m = re.search(r'"cfb2h":"([^"]+)"', html)
        bl = bl_m.group(1) if bl_m else ""
        rpc_url = (
            "https://cloud.google.com/_/GoogleCloudUxWebAppCgcUi/data/batchexecute"
            f"?rpcids=jBDUmc&source-path=%2Fskus&bl={urllib.parse.quote(bl)}&hl=en-US&rt=c"
        )
        queries = custom_queries or [
            "Gemini 4", "Gemini 5", "Gemini Decision", "Gemini Nano Banana",
            "Sonic", "Muse",
            "Claude", "DeepSeek",
            "Llama 5", "Mistral", "Veo 4", "Imagen 5", "Lyria 3", "Lyria 4",
        ]
        seen_sku_ids: Set[str] = set()
        out_skus: List[Dict[str, str]] = []
        target_services = {self.VERTEX_BILLING_SERVICE_ID, self.GEMINI_API_BILLING_SERVICE_ID}

        for q in queries:
            next_tok = ""
            visited_tokens: Set[str] = set()
            for _ in range(25):
                inner = [q, "USD", next_tok] if next_tok else [q, "USD"]
                freq = json.dumps([[["jBDUmc", json.dumps(inner), None, "generic"]]])
                body = urllib.parse.urlencode({"f.req": freq}).encode("utf-8")
                req = urllib.request.Request(
                    rpc_url,
                    data=body,
                    headers={"User-Agent": ua, "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"},
                )
                with urllib.request.urlopen(req, timeout=12) as r:
                    raw = r.read().decode("utf-8", "ignore")
                m = re.search(r'\["wrb\.fr","jBDUmc","((?:\\.|[^"\\])*)"', raw)
                if not m:
                    break
                payload = json.loads(json.loads('"' + m.group(1) + '"'))
                if not isinstance(payload, list) or len(payload) < 2 or not isinstance(payload[1], list):
                    break
                page_new = 0
                for svc_group in payload[1]:
                    if not isinstance(svc_group, list) or len(svc_group) < 3:
                        continue
                    svc_id = str(svc_group[0] or "")
                    svc_name = str(svc_group[1] or "")
                    if svc_id not in target_services:
                        continue
                    rows = svc_group[2]
                    if not isinstance(rows, list):
                        continue
                    for row in rows:
                        if not isinstance(row, list) or len(row) < 2:
                            continue
                        sku_id = str(row[0] or "").strip()
                        desc = str(row[1] or "").strip()
                        prices = row[3] if len(row) > 3 and isinstance(row[3], list) else []
                        price_str = str(prices[0]) if prices else ""
                        if sku_id and sku_id not in seen_sku_ids:
                            seen_sku_ids.add(sku_id)
                            page_new += 1
                            out_skus.append(
                                {
                                    "skuId": sku_id,
                                    "serviceId": svc_id,
                                    "serviceName": svc_name,
                                    "description": f"{desc} ({price_str})" if price_str else desc,
                                    "rawDescription": desc,
                                }
                            )
                cand_tok = str(payload[0] or "").strip() if isinstance(payload[0], str) else ""
                if not cand_tok or cand_tok in visited_tokens or page_new == 0:
                    break
                visited_tokens.add(cand_tok)
                next_tok = cand_tok
        return out_skus

    @classmethod
    def _fmt_usd_price(cls, val: float) -> str:
        if val < 0.1 and round(val * 1000) % 10 != 0:
            return f"${val:.3f}"
        if round(val * 1000) % 10 != 0:
            return f"${val:.3f}"
        return f"${val:.2f}"

    @classmethod
    def _summarize_billing_skus(
        cls,
        sku_entries: List[Dict[str, Any]],
        model_slug: str,
    ) -> Dict[str, Any]:
        """Parse concise Standard / Image Output / Batch-Flex / Priority pricing rows from Cloud Billing SKUs."""
        prices: Dict[str, float] = {}
        input_mods: List[str] = []
        gemini_cnt = 0
        vertex_cnt = 0
        matched_cnt = 0
        price_re = re.compile(r"\(\s*([0-9]+(?:\.[0-9]+)?)\s*USD\s+per\s+1,000,000\s+(count|hour)\s*\)", re.I)

        for sku in sku_entries:
            if not isinstance(sku, dict):
                continue
            raw_desc = str(sku.get("rawDescription") or sku.get("description") or "").strip()
            full_desc = str(sku.get("description") or raw_desc).strip()
            if not raw_desc:
                continue
            if model_slug:
                hits = [
                    re.sub(r"[^a-z0-9.]+", "-", h.strip().lower()).strip("-")
                    for h in cls._BILLING_SKU_MODEL_RE.findall(raw_desc)
                ]
                if hits and model_slug not in hits:
                    continue
            matched_cnt += 1
            svc_id = str(sku.get("serviceId") or "")
            svc_name = str(sku.get("serviceName") or "").lower()
            if svc_id == cls.GEMINI_API_BILLING_SERVICE_ID or "gemini api" in svc_name:
                gemini_cnt += 1
            elif svc_id == cls.VERTEX_BILLING_SERVICE_ID or "vertex" in svc_name:
                vertex_cnt += 1

            pm = price_re.search(full_desc)
            if not pm:
                continue
            val = float(pm.group(1))
            unit = pm.group(2).lower()
            low = raw_desc.lower()
            if "storage" in low or unit == "hour":
                prices.setdefault("cache_storage_hr", val)
                continue

            is_cached = "cach" in low
            is_output = "output" in low
            is_input = "input" in low and not is_output
            is_priority = "priority" in low
            is_batch = any(t in low for t in ("batch", "flex", "offpeak"))
            tier = "priority" if is_priority else ("batch" if is_batch else "standard")

            if is_input and not is_cached:
                for mod_lbl, mod_tok in (("Text", "text"), ("Image", "image"), ("Video", "video"), ("Audio", "audio")):
                    if re.search(rf"\b{mod_tok}\b", low) and mod_lbl not in input_mods:
                        input_mods.append(mod_lbl)

            if is_cached:
                if "text" in low or f"{tier}_cached_in" not in prices:
                    prices[f"{tier}_cached_in"] = val
            elif is_output:
                if re.search(r"\bimage\b", low):
                    prices.setdefault(f"{tier}_image_out", val)
                elif re.search(r"\bvideo\b", low):
                    prices.setdefault(f"{tier}_video_out", val)
                elif re.search(r"\baudio\b", low):
                    prices.setdefault(f"{tier}_audio_out", val)
                else:
                    prices.setdefault(f"{tier}_text_out", val)
            elif is_input:
                if re.search(r"\btext\b", low) or f"{tier}_text_in" not in prices:
                    prices[f"{tier}_text_in"] = val

        rows: List[Dict[str, str]] = []
        fmt = cls._fmt_usd_price
        if "standard_text_in" in prices or "standard_text_out" in prices:
            in_s = fmt(prices["standard_text_in"]) if "standard_text_in" in prices else "—"
            out_s = fmt(prices["standard_text_out"]) if "standard_text_out" in prices else "—"
            line = f"`{in_s} / {out_s}` text in / out"
            if "standard_cached_in" in prices:
                line += f" · `{fmt(prices['standard_cached_in'])}` cached"
            if len(input_mods) > 1:
                line += f" ({' · '.join(input_mods)} in)"
            rows.append({"label": "Standard", "text": line})

        if "standard_image_out" in prices or "batch_image_out" in prices or "priority_image_out" in prices:
            img_parts: List[str] = []
            if "standard_image_out" in prices:
                img_parts.append(f"`{fmt(prices['standard_image_out'])} / 1M` Standard")
            if "batch_image_out" in prices:
                img_parts.append(f"`{fmt(prices['batch_image_out'])}` Batch / Flex")
            if "priority_image_out" in prices:
                img_parts.append(f"`{fmt(prices['priority_image_out'])}` Priority")
            rows.append({"label": "Image Output", "text": " · ".join(img_parts)})

        tier_parts: List[str] = []
        if "batch_text_in" in prices or "batch_text_out" in prices:
            bi = fmt(prices["batch_text_in"]) if "batch_text_in" in prices else "—"
            bo = fmt(prices["batch_text_out"]) if "batch_text_out" in prices else "—"
            b_str = f"`{bi} / {bo}`"
            if "batch_cached_in" in prices:
                b_str += f" (`{fmt(prices['batch_cached_in'])}` cached)"
            tier_parts.append(b_str)
        if "priority_text_in" in prices or "priority_text_out" in prices:
            pi = fmt(prices["priority_text_in"]) if "priority_text_in" in prices else "—"
            po = fmt(prices["priority_text_out"]) if "priority_text_out" in prices else "—"
            tier_parts.append(f"Priority `{pi} / {po}`")
        if tier_parts:
            rows.append({"label": "Batch / Flex", "text": " · ".join(tier_parts)})

        if gemini_cnt and vertex_cnt:
            services_label = "Gemini API & Vertex AI"
        elif gemini_cnt:
            services_label = "Gemini API"
        else:
            services_label = "Vertex AI"

        headline_price = ""
        if "standard_text_in" in prices and "standard_text_out" in prices:
            headline_price = f"{fmt(prices['standard_text_in'])} / {fmt(prices['standard_text_out'])} per 1M"
        elif "standard_image_out" in prices:
            headline_price = f"{fmt(prices['standard_image_out'])} / 1M image out"

        return {
            "total_skus": matched_cnt,
            "gemini_api_skus": gemini_cnt,
            "vertex_ai_skus": vertex_cnt,
            "services_label": services_label,
            "headline_price": headline_price,
            "input_modalities": input_mods,
            "rows": rows,
        }

    def _accumulate_billing_sku_models(
        self,
        sku_entries: List[Dict[str, Any]],
        sku_counts_by_model: Dict[str, int],
        sku_samples_by_model: Dict[str, List[str]],
        sku_records_by_model: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    ) -> None:
        """Extract model family slugs and SKU sample descriptions from billing catalog records."""
        for sku in sku_entries:
            if not isinstance(sku, dict):
                continue
            raw_desc = str(sku.get("rawDescription") or sku.get("description") or "").strip()
            if not raw_desc:
                continue
            sample_desc = str(sku.get("description") or raw_desc).strip()
            for match in self._BILLING_SKU_MODEL_RE.findall(raw_desc):
                slug = re.sub(r"[^a-z0-9.]+", "-", match.strip().lower()).strip("-")
                if not slug or is_legacy_model_id(slug) or self._BILLING_NON_MODEL_SUFFIX_RE.search(slug):
                    continue
                sku_counts_by_model[slug] = sku_counts_by_model.get(slug, 0) + 1
                samples = sku_samples_by_model.setdefault(slug, [])
                if len(samples) < 6 and sample_desc not in samples:
                    samples.append(sample_desc)
                if sku_records_by_model is not None:
                    sku_records_by_model.setdefault(slug, []).append(sku)

    def _finalize_cloud_billing_skus(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
        sku_counts_by_model: Dict[str, int],
        sku_samples_by_model: Dict[str, List[str]],
        keyless: bool = False,
        sku_records_by_model: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Update Cloud Billing SKU baselines cleanly and emit cards for newly spotted families."""
        cards: List[Dict[str, Any]] = []
        if not sku_counts_by_model:
            return cards, False

        cb_state: Dict[str, Any] = dict(baselines.get("cloud_billing_skus", {}))
        seen_families: Set[str] = set(cb_state.get("seen_model_families", []))
        is_bootstrap = len(seen_families) == 0

        curr_families = sorted(sku_counts_by_model.keys())
        if is_bootstrap and not known_canon:
            cb_state["seen_model_families"] = curr_families
            cb_state["sku_counts"] = dict(sku_counts_by_model)
            baselines["cloud_billing_skus"] = cb_state
            return cards, True

        added = [
            m for m in curr_families
            if m not in seen_families
            and not is_legacy_model_id(m)
            and not self._BILLING_NON_MODEL_SUFFIX_RE.search(m)
            and _canonical_model_slug(m) not in known_canon
        ]
        for m in added:
            p_info = infer_provider(m)
            if p_info["slug"] == "openrouter":
                p_info = {"name": "GOOGLE", "slug": "google", "color": "#38bdf8"}
            cnt = sku_counts_by_model.get(m, 1)
            pretty = humanize_model_id(m)
            model_records: List[Dict[str, Any]] = list((sku_records_by_model or {}).get(m, []))
            if keyless:
                try:
                    exact_skus = self._fetch_keyless_public_skus([pretty])
                    exact_matched = [
                        s for s in exact_skus
                        if any(
                            re.sub(r"[^a-z0-9.]+", "-", hit.strip().lower()).strip("-") == m
                            for hit in self._BILLING_SKU_MODEL_RE.findall(s.get("rawDescription", ""))
                        )
                    ]
                    exact_cnt = len(exact_matched)
                    if exact_cnt > cnt:
                        cnt = exact_cnt
                        sku_counts_by_model[m] = cnt
                        model_records = exact_matched
                        exact_samples = sku_samples_by_model.setdefault(m, [])
                        for s in exact_matched:
                            s_desc = str(s.get("description") or s.get("rawDescription") or "").strip()
                            if s_desc and len(exact_samples) < 6 and s_desc not in exact_samples:
                                exact_samples.append(s_desc)
                except Exception:
                    pass
            billing_pricing = self._summarize_billing_skus(model_records, m)
            if cnt > int(billing_pricing.get("total_skus") or 0):
                billing_pricing["total_skus"] = cnt
            svc_lbl = str(billing_pricing.get("services_label") or "Vertex AI")
            sig = hashlib.sha256(f"cloud-billing:{m}:{cnt}".encode("utf-8")).hexdigest()[:8]
            cards.append(
                {
                    "id": f"cloud-billing-vertex-{sig}",
                    "category": "cli-sdk-diff",
                    "scanner": "cloud-billing",
                    "header": f"CLOUD BILLING PRICING · {p_info['name']}",
                    "title": f"{pretty} Spotted in Google Cloud Billing Catalog ({cnt} {svc_lbl} SKUs)",
                    "subtitle": f"Service: {svc_lbl} · {cnt} published billing SKUs in cloudbilling.googleapis.com",
                    "build_label": "Cloud Billing SKUs",
                    "build_transition": f"{svc_lbl} (+{cnt} published billing SKUs)",
                    "models": [{"id": m, "name": f"{pretty} ({cnt} {svc_lbl} billing SKUs)"}],
                    "evidence": f"{cnt} published billing SKUs (cloudbilling.googleapis.com/v1/services/{self.VERTEX_BILLING_SERVICE_ID}/skus)",
                    "source_text": f"Google Cloud public billing catalog ({svc_lbl} SKUs).",
                    "disclaimer_1": "Billing listing only; not confirmation of public API access.",
                    "disclaimer_2": "SKU descriptions do not establish the public inference model ID.",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "billing_pricing": billing_pricing,
                    "sku_samples": sku_samples_by_model.get(m, []),
                    "links": [
                        {"label": "Google Cloud SKUs", "url": f"https://cloud.google.com/skus?currency=USD&filter={urllib.parse.quote(pretty)}"},
                        {"label": "Vertex AI Pricing", "url": "https://cloud.google.com/vertex-ai/generative-ai/pricing"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                }
            )

        new_seen = sorted(seen_families | set(curr_families))
        merged_counts = {**cb_state.get("sku_counts", {}), **sku_counts_by_model}
        changed = set(new_seen) != seen_families or cb_state.get("sku_counts") != merged_counts
        if changed:
            cb_state["seen_model_families"] = new_seen
            cb_state["sku_counts"] = merged_counts
            baselines["cloud_billing_skus"] = cb_state

        return cards, changed

    def _scan_cloud_billing_skus(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Poll the official Vertex AI billing catalog (cloudbilling.googleapis.com/v1/services/C7E2-9256-1C43/skus)
        for model-family listings. Does not issue network requests when GCP/API credentials are missing.
        """
        token, _ = self._mint_gcp_bearer_token()
        api_key = (os.environ.get("GCP_BILLING_API_KEY") or os.environ.get("GEMINI_API_KEY") or "").strip()
        if not token and not api_key:
            self._record_source_health("cloud-billing", "disabled", "missing_credentials")
            return [], False

        hdrs: Dict[str, str] = {"Accept": "application/json", "User-Agent": "ModelPulse-Tracker/2.0"}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        elif api_key:
            hdrs["x-goog-api-key"] = api_key

        sku_counts_by_model: Dict[str, int] = {}
        sku_samples_by_model: Dict[str, List[str]] = {}
        sku_records_by_model: Dict[str, List[Dict[str, Any]]] = {}
        next_tok = ""
        page_tokens: Set[str] = set()

        for _ in range(15):
            url = f"https://cloudbilling.googleapis.com/v1/services/{self.VERTEX_BILLING_SERVICE_ID}/skus?pageSize=5000"
            if next_tok:
                url += f"&pageToken={urllib.parse.quote(next_tok)}"
            try:
                doc = _http_get_json(url, timeout=25, extra_headers=hdrs)
            except Exception as exc:
                reason = f"HTTP {exc.code}" if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
                self._record_source_health("cloud-billing", "failed", reason)
                print(f"[HighAlphaScanner] Cloud Billing SKU API failed: {reason}")
                return [], False
            if not isinstance(doc, dict) or not isinstance(doc.get("skus"), list):
                self._record_source_health("cloud-billing", "failed", "invalid_response")
                return [], False
            self._accumulate_billing_sku_models(doc["skus"], sku_counts_by_model, sku_samples_by_model, sku_records_by_model)
            next_tok = str(doc.get("nextPageToken") or "").strip()
            if not next_tok:
                break
            if next_tok in page_tokens:
                self._record_source_health("cloud-billing", "failed", "repeated_page_token")
                return [], False
            page_tokens.add(next_tok)
        else:
            self._record_source_health("cloud-billing", "failed", "pagination_limit")
            return [], False

        self._record_source_health("cloud-billing", "ok")
        return self._finalize_cloud_billing_skus(
            baselines, known_canon, sku_counts_by_model, sku_samples_by_model, keyless=False, sku_records_by_model=sku_records_by_model
        )

    def _scan_public_cloud_billing_skus(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Poll Google Cloud's keyless public SKU catalog RPC (cloud.google.com/skus) across
        Vertex AI and Gemini API whenever the authenticated Cloud Billing API did not succeed.
        """
        if self.source_health.get("cloud-billing", {}).get("status") == "ok":
            self._record_source_health("cloud-billing-public", "skipped", "authenticated_catalog_ok")
            return [], False
        try:
            pub_skus = self._fetch_keyless_public_skus()
        except Exception as exc:
            self._record_source_health("cloud-billing-public", "failed", type(exc).__name__)
            print(f"[HighAlphaScanner] Keyless Cloud Billing SKU RPC failed: {type(exc).__name__}")
            return [], False
        self._record_source_health("cloud-billing-public", "ok")
        cb_prev = self.source_health.get("cloud-billing")
        if cb_prev and cb_prev.get("status") == "failed":
            prev_reason = cb_prev.get("reason") or "HTTPError"
            self._record_source_health("cloud-billing", "ok", f"fallback via public SKU catalog ({prev_reason})")
        sku_counts_by_model: Dict[str, int] = {}
        sku_samples_by_model: Dict[str, List[str]] = {}
        sku_records_by_model: Dict[str, List[Dict[str, Any]]] = {}
        self._accumulate_billing_sku_models(pub_skus, sku_counts_by_model, sku_samples_by_model, sku_records_by_model)
        return self._finalize_cloud_billing_skus(
            baselines, known_canon, sku_counts_by_model, sku_samples_by_model, keyless=True, sku_records_by_model=sku_records_by_model
        )

    @staticmethod
    def _classify_build_model_transitions(
        curr_models: Iterable[str],
        prev_current: Optional[Iterable[str]],
        seen_models: Iterable[str],
        positive_control_ok: bool = True,
    ) -> Dict[str, List[str]]:
        """
        Classify live build models against the previous build's `current_models` snapshot
        and historical `seen_models` into four distinct lifecycle events:
          - NEW: First-ever discovery (in curr, not in seen).
          - REMOVED: Disappeared from the latest build (in prev_current, not in curr).
          - RETURNED: Previously removed but detected again (in curr, not in prev_current, in seen).
          - UNCHANGED: Already present in the previous build (in curr and prev_current).
        When `prev_current` is None (one-time migration from legacy monotonic `models` baselines),
        REMOVED and RETURNED are left empty so historical removals are never misclassified.
        """
        curr_set = {str(m).strip() for m in curr_models if str(m).strip()}
        seen_set = {str(m).strip() for m in seen_models if str(m).strip()}
        new_ids = sorted(curr_set - seen_set)
        if prev_current is None:
            return {
                "NEW": new_ids,
                "REMOVED": [],
                "RETURNED": [],
                "UNCHANGED": sorted(curr_set & seen_set),
            }
        prev_curr_set = {str(m).strip() for m in prev_current if str(m).strip()}
        removed_ids = sorted(prev_curr_set - curr_set) if positive_control_ok else []
        returned_ids = sorted((curr_set - prev_curr_set) & seen_set)
        unchanged_ids = sorted(curr_set & prev_curr_set)
        return {
            "NEW": new_ids,
            "REMOVED": removed_ids,
            "RETURNED": returned_ids,
            "UNCHANGED": unchanged_ids,
        }

    def _scan_factory_droid_cli(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitor Factory's Droid CLI (@factory/cli on npm / downloads.factory.ai) by reading
        the .bun ELF section via HTTP Range requests whenever a new release version lands.
        Tracks `current_models` separately from `seen_models` (NEW / REMOVED / RETURNED / UNCHANGED).
        """
        import struct

        cards: List[Dict[str, Any]] = []
        changed = False
        droid_state: Dict[str, Any] = dict(baselines.get("factory_droid_cli", {}))
        last_ver = str(droid_state.get("version") or "").strip()
        seen_models: Set[str] = set(droid_state.get("seen_models") or droid_state.get("models") or [])
        prev_current: Optional[Set[str]] = (
            set(droid_state["current_models"]) if "current_models" in droid_state else None
        )
        prev_removed: Set[str] = set(droid_state.get("removed_models", []))

        meta = _http_get_json("https://registry.npmjs.org/@factory/cli/latest", timeout=15)
        if not isinstance(meta, dict):
            return cards, changed
        curr_ver = str(meta.get("version") or "").strip()
        if not curr_ver or curr_ver == last_ver:
            return cards, changed

        bin_url = f"https://downloads.factory.ai/factory-cli/releases/{curr_ver}/linux/x64/droid"
        artifact_modified_at = ""

        def _range_get(start: int, end: int) -> bytes:
            nonlocal artifact_modified_at
            req = urllib.request.Request(
                bin_url,
                headers={"User-Agent": "ModelPulse-Tracker/2.0", "Range": f"bytes={start}-{end}"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                expected = end - start + 1
                if resp.status != 206 or not re.fullmatch(rf"bytes {start}-{end}/\d+", resp.headers.get("Content-Range", "")):
                    raise ValueError("Factory binary did not honor requested byte range")
                artifact_modified_at = artifact_modified_at or resp.headers.get("Last-Modified", "")
                data = resp.read(expected + 1)
                if len(data) != expected:
                    raise ValueError("Factory binary returned an incomplete byte range")
                return data

        head = _range_get(0, 4095)
        if len(head) < 64 or head[:4] != b"\x7fELF":
            return cards, changed
        e_shoff = struct.unpack_from("<Q", head, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", head, 58)
        sh_table = _range_get(e_shoff, e_shoff + e_shentsize * e_shnum - 1)
        str_sec = sh_table[e_shstrndx * e_shentsize : (e_shstrndx + 1) * e_shentsize]
        str_off, str_size = struct.unpack_from("<QQ", str_sec, 24)
        shstrtab = _range_get(str_off, str_off + str_size - 1)

        bun_text = ""
        for i in range(e_shnum):
            ent = sh_table[i * e_shentsize : (i + 1) * e_shentsize]
            sh_name = struct.unpack_from("<I", ent, 0)[0]
            sh_offset, sh_size = struct.unpack_from("<QQ", ent, 24)
            name_end = shstrtab.find(b"\x00", sh_name)
            sec_name = shstrtab[sh_name:name_end].decode("ascii", errors="ignore")
            if sec_name == ".bun":
                chunk = _range_get(sh_offset, sh_offset + min(sh_size - 1, 16000000))
                # Bun JSC bytecode string pools use 8-byte StringImpl headers
                # ([len_u24][0x80][hash_3b][0x00]) and omit null padding when a string's
                # byte length is a multiple of 4; replace headers with newlines so the
                # next string's ASCII length byte never collides with the previous string.
                chunk = re.sub(rb".[\x00-\x03]\x00\x80.{3}\x00", b"\n", chunk, flags=re.DOTALL)
                bun_text = chunk.decode("utf-8", errors="ignore")
                break

        if not bun_text:
            return cards, changed

        found = sorted(
            m for m in extract_models_from_text(bun_text)
            if not is_legacy_model_id(m)
        )
        found_set = set(found)
        pos_ok = (prev_current is None) or (len(prev_current) == 0) or (len(found_set) >= max(3, int(len(prev_current) * 0.5)))
        transitions = self._classify_build_model_transitions(
            found_set, prev_current, seen_models, positive_control_ok=pos_ok
        )
        added = [m for m in transitions["NEW"] if _canonical_model_slug(m) not in known_canon]
        returned = [m for m in transitions["RETURNED"] if _canonical_model_slug(m) not in known_canon]
        removed = [m for m in transitions["REMOVED"] if _canonical_model_slug(m) not in known_canon]

        if added and seen_models:
            p_info = infer_provider(added[0])
            cards.append(
                {
                    "id": f"cli-factory-droid-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "NEW",
                    "header": f"CLI BINARY DIFF · FACTORY DROID · {p_info['name']}",
                    "title": f"Factory Droid CLI v{curr_ver} ({', '.join(added[:3])})",
                    "subtitle": f"First-ever detection in Factory Droid CLI (@factory/cli v{last_ver} -> v{curr_ver}) built-in model registry.",
                    "build_label": "Droid CLI Diff",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in added[:8]],
                    "evidence": f"@factory/cli v{curr_ver} (.bun ELF section in downloads.factory.ai/factory-cli/releases/{curr_ver}/linux/x64/droid)",
                    "source_text": "Factory Droid CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@factory/cli)", "url": "https://www.npmjs.com/package/@factory/cli?activeTab=versions"},
                        {"label": "Factory Docs", "url": "https://docs.factory.ai"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )
        if returned:
            p_info = infer_provider(returned[0])
            cards.append(
                {
                    "id": f"cli-factory-droid-returned-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "RETURNED",
                    "header": f"CLI BINARY RE-APPEARANCE · FACTORY DROID · {p_info['name']}",
                    "title": f"Factory Droid CLI v{curr_ver}: Returned ({', '.join(returned[:3])})",
                    "subtitle": f"Previously removed model ID(s) returned in Factory Droid CLI (@factory/cli v{last_ver} -> v{curr_ver}).",
                    "build_label": "Droid CLI Returned",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in returned[:8]],
                    "evidence": f"@factory/cli v{curr_ver} (.bun ELF section in downloads.factory.ai/factory-cli/releases/{curr_ver}/linux/x64/droid)",
                    "source_text": "Factory Droid CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@factory/cli)", "url": "https://www.npmjs.com/package/@factory/cli?activeTab=versions"},
                        {"label": "Factory Docs", "url": "https://docs.factory.ai"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )
        if removed:
            p_info = infer_provider(removed[0])
            cards.append(
                {
                    "id": f"cli-factory-droid-removed-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "REMOVED",
                    "skip_discord": True,
                    "header": f"CLI BINARY SCRUB · FACTORY DROID · {p_info['name']}",
                    "title": f"Factory Droid CLI v{curr_ver}: Removed ({', '.join(removed[:3])})",
                    "subtitle": f"Model ID(s) removed from Factory Droid CLI (@factory/cli v{last_ver} -> v{curr_ver}) built-in model registry.",
                    "build_label": "Droid CLI Removed",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in removed[:8]],
                    "evidence": f"@factory/cli v{curr_ver} (.bun ELF section in downloads.factory.ai/factory-cli/releases/{curr_ver}/linux/x64/droid)",
                    "source_text": "Factory Droid CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@factory/cli)", "url": "https://www.npmjs.com/package/@factory/cli?activeTab=versions"},
                        {"label": "Factory Docs", "url": "https://docs.factory.ai"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )

        droid_state.pop("models", None)
        droid_state["version"] = curr_ver
        droid_state["current_models"] = found
        droid_state["seen_models"] = sorted(seen_models | found_set)
        droid_state["removed_models"] = sorted((prev_removed - found_set) | set(transitions["REMOVED"]))
        droid_state["last_transition"] = {
            "from": last_ver,
            "to": curr_ver,
            "new": transitions["NEW"],
            "removed": transitions["REMOVED"],
            "returned": transitions["RETURNED"],
            "unchanged_count": len(transitions["UNCHANGED"]),
        }
        baselines["factory_droid_cli"] = droid_state
        return cards, True

    _AMP_NON_MODEL_GPT_TAILS: Set[str] = {
        "token", "tokens", "tokenizer", "model", "models", "prompt", "prompts", "client",
        "config", "default", "error", "cache", "proxy", "stream", "style", "index", "tools",
        "vision", "turbo", "chat", "mini", "nano", "pro", "fast", "base", "plus", "auto",
        "code", "codex", "batch", "flex", "free", "paid", "beta", "alpha", "latest", "preview",
    }

    @classmethod
    def _extract_amp_registry_codenames(cls, bun_text: str) -> Set[str]:
        """Extract unseen word-codename `gpt-<word>` entries sitting directly inside AMP CLI's model registry cluster."""
        out: Set[str] = set()
        for anchor in re.finditer(r"\bgpt-(?:6-astra|6-cyber|6\.2-astra|6\.1-sol)\b", bun_text, re.I):
            win = bun_text[max(0, anchor.start() - 320) : min(len(bun_text), anchor.end() + 480)]
            for m in re.findall(r"\bgpt-([a-z]{4,16})\b", win, re.I):
                tail = m.lower()
                if tail not in cls._AMP_NON_MODEL_GPT_TAILS:
                    out.add(f"gpt-{tail}")
        return out

    def _scan_amp_cli(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitor Sourcegraph/Amp CLI (static.ampcode.com/cli/cli-version.txt & amp-linux-x64)
        by reading its .bun ELF section via HTTP Range requests whenever a new build ships.
        Tracks `current_models` separately from `seen_models` (NEW / REMOVED / RETURNED / UNCHANGED).
        """
        import struct

        cards: List[Dict[str, Any]] = []
        changed = False
        amp_state: Dict[str, Any] = dict(baselines.get("amp_cli", {}))
        last_ver = str(amp_state.get("version") or "").strip()
        seen_models: Set[str] = set(amp_state.get("seen_models") or amp_state.get("models") or [])
        prev_current: Optional[Set[str]] = (
            set(amp_state["current_models"]) if "current_models" in amp_state else None
        )
        prev_removed: Set[str] = set(amp_state.get("removed_models", []))

        ver_txt = _http_get_text("https://static.ampcode.com/cli/cli-version.txt", timeout=12).strip()
        curr_ver = ver_txt.splitlines()[0].strip() if ver_txt else ""
        if not curr_ver or curr_ver == last_ver:
            return cards, changed

        bin_url = f"https://static.ampcode.com/cli/{curr_ver}/amp-linux-x64"
        artifact_modified_at = ""

        def _range_get(start: int, end: int) -> bytes:
            nonlocal artifact_modified_at
            req = urllib.request.Request(
                bin_url,
                headers={"User-Agent": "ModelPulse-Tracker/2.0", "Range": f"bytes={start}-{end}"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                expected = end - start + 1
                if resp.status != 206 or not re.fullmatch(rf"bytes {start}-{end}/\d+", resp.headers.get("Content-Range", "")):
                    raise ValueError("AMP CLI binary did not honor requested byte range")
                artifact_modified_at = artifact_modified_at or resp.headers.get("Last-Modified", "")
                data = resp.read(expected + 1)
                if len(data) != expected:
                    raise ValueError("AMP CLI binary returned an incomplete byte range")
                return data

        head = _range_get(0, 4095)
        if len(head) < 64 or head[:4] != b"\x7fELF":
            return cards, changed
        e_shoff = struct.unpack_from("<Q", head, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", head, 58)
        sh_table = _range_get(e_shoff, e_shoff + e_shentsize * e_shnum - 1)
        str_sec = sh_table[e_shstrndx * e_shentsize : (e_shstrndx + 1) * e_shentsize]
        str_off, str_size = struct.unpack_from("<QQ", str_sec, 24)
        shstrtab = _range_get(str_off, str_off + str_size - 1)

        bun_text = ""
        for i in range(e_shnum):
            ent = sh_table[i * e_shentsize : (i + 1) * e_shentsize]
            sh_name = struct.unpack_from("<I", ent, 0)[0]
            sh_offset, sh_size = struct.unpack_from("<QQ", ent, 24)
            name_end = shstrtab.find(b"\x00", sh_name)
            sec_name = shstrtab[sh_name:name_end].decode("ascii", errors="ignore")
            if sec_name == ".bun":
                cap = min(sh_size, 64 * 1024 * 1024)
                chunk_sz = 8 * 1024 * 1024
                slices = [
                    (sh_offset + off, sh_offset + min(cap, off + chunk_sz) - 1)
                    for off in range(0, cap, chunk_sz)
                ]
                with ThreadPoolExecutor(max_workers=min(6, len(slices))) as rpool:
                    raw_parts = list(rpool.map(lambda r: _range_get(r[0], r[1]), slices))
                raw_bun = b"".join(raw_parts)
                raw_bun = re.sub(rb".[\x00-\x03]\x00\x80.{3}\x00", b"\n", raw_bun, flags=re.DOTALL)
                bun_text = raw_bun.decode("utf-8", errors="ignore")
                break

        if not bun_text:
            return cards, changed

        found_set_raw = extract_models_from_text(bun_text) | self._extract_amp_registry_codenames(bun_text)
        found = sorted(m for m in found_set_raw if not is_legacy_model_id(m))
        found_set = set(found)
        pos_ok = (prev_current is None) or (len(prev_current) == 0) or (len(found_set) >= max(3, int(len(prev_current) * 0.5)))
        transitions = self._classify_build_model_transitions(
            found_set, prev_current, seen_models, positive_control_ok=pos_ok
        )
        added = [m for m in transitions["NEW"] if _canonical_model_slug(m) not in known_canon]
        returned = [m for m in transitions["RETURNED"] if _canonical_model_slug(m) not in known_canon]
        removed = [m for m in transitions["REMOVED"] if _canonical_model_slug(m) not in known_canon]

        if added and seen_models:
            p_info = infer_provider(added[0])
            cards.append(
                {
                    "id": f"cli-amp-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "NEW",
                    "header": f"CLI BINARY DIFF · AMP CLI · {p_info['name']}",
                    "title": f"AMP CLI v{curr_ver} ({', '.join(added[:3])})",
                    "subtitle": f"First-ever detection in AMP CLI (@ampcode/cli {last_ver} -> {curr_ver}) built-in model registry.",
                    "build_label": "AMP CLI Diff",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in added[:8]],
                    "evidence": f"@ampcode/cli v{curr_ver} (.bun ELF section in static.ampcode.com/cli/{curr_ver}/amp-linux-x64)",
                    "source_text": "AMP CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@ampcode/cli)", "url": "https://www.npmjs.com/package/@ampcode/cli?activeTab=versions"},
                        {"label": "Amp Docs", "url": "https://ampcode.com/docs"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )
        if returned:
            p_info = infer_provider(returned[0])
            cards.append(
                {
                    "id": f"cli-amp-returned-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "RETURNED",
                    "header": f"CLI BINARY RE-APPEARANCE · AMP CLI · {p_info['name']}",
                    "title": f"AMP CLI v{curr_ver}: Returned ({', '.join(returned[:3])})",
                    "subtitle": f"Previously removed model ID(s) returned in AMP CLI (@ampcode/cli {last_ver} -> {curr_ver}).",
                    "build_label": "AMP CLI Returned",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in returned[:8]],
                    "evidence": f"@ampcode/cli v{curr_ver} (.bun ELF section in static.ampcode.com/cli/{curr_ver}/amp-linux-x64)",
                    "source_text": "AMP CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@ampcode/cli)", "url": "https://www.npmjs.com/package/@ampcode/cli?activeTab=versions"},
                        {"label": "Amp Docs", "url": "https://ampcode.com/docs"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )
        if removed:
            p_info = infer_provider(removed[0])
            cards.append(
                {
                    "id": f"cli-amp-removed-{last_ver}-{curr_ver}",
                    "category": "cli-sdk-diff",
                    "scanner": "npm",
                    "model_event": "REMOVED",
                    "skip_discord": True,
                    "header": f"CLI BINARY SCRUB · AMP CLI · {p_info['name']}",
                    "title": f"AMP CLI v{curr_ver}: Removed ({', '.join(removed[:3])})",
                    "subtitle": f"Model ID(s) removed from AMP CLI (@ampcode/cli {last_ver} -> {curr_ver}) built-in model registry.",
                    "build_label": "AMP CLI Removed",
                    "build_transition": f"{last_ver} -> {curr_ver}",
                    "old_version": last_ver,
                    "new_version": curr_ver,
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in removed[:8]],
                    "evidence": f"@ampcode/cli v{curr_ver} (.bun ELF section in static.ampcode.com/cli/{curr_ver}/amp-linux-x64)",
                    "source_text": "AMP CLI standalone binary (.bun ELF section).",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": p_info["name"],
                    "provider_slug": p_info["slug"],
                    "accent_color": p_info["color"],
                    "links": [
                        {"label": "npm (@ampcode/cli)", "url": "https://www.npmjs.com/package/@ampcode/cli?activeTab=versions"},
                        {"label": "Amp Docs", "url": "https://ampcode.com/docs"},
                    ],
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                    "artifact_modified_at": artifact_modified_at,
                }
            )

        amp_state.pop("models", None)
        amp_state["version"] = curr_ver
        amp_state["current_models"] = found
        amp_state["seen_models"] = sorted(seen_models | found_set)
        amp_state["removed_models"] = sorted((prev_removed - found_set) | set(transitions["REMOVED"]))
        amp_state["last_transition"] = {
            "from": last_ver,
            "to": curr_ver,
            "new": transitions["NEW"],
            "removed": transitions["REMOVED"],
            "returned": transitions["RETURNED"],
            "unchanged_count": len(transitions["UNCHANGED"]),
        }
        baselines["amp_cli"] = amp_state
        return cards, True

    EVAL_LEADERBOARDS_POLL_SECONDS = 1800
    TERMINAL_BENCH_URL = "https://www.tbench.ai/leaderboard"
    ARC_AGI_URL = "https://arcprize.org/leaderboard"
    LIVEBENCH_URL = "https://livebench.ai/"

    @staticmethod
    def _parse_terminal_bench_html(html_text: str) -> List[Dict[str, Any]]:
        """Parse Terminal-Bench live SSR Next.js RSC rows into normalized Top-20 candidates."""
        if not html_text:
            return []
        unesc = html_text.replace('\\"', '"')
        pat = re.compile(
            r'"display_date":"([^"]+)","agent_display":\{"url":"[^"]*","label":"([^"]+)"\},'
            r'"model_display":\{"url":"[^"]*","label":"([^"]+)"\}(?:,"reasoning_effort":"([^"]+)")?'
            r'.*?"accuracy":([0-9.]+)(?:.*?"total_cost_usd":([0-9.]+))?'
        )
        best_by_key: Dict[str, Dict[str, Any]] = {}
        for m in pat.finditer(unesc):
            dt, agent, model, effort, acc_s, cost_s = m.groups()
            try:
                acc = round(float(acc_s), 2)
            except ValueError:
                continue
            cost = round(float(cost_s), 2) if cost_s else 0.0
            label = f"{model} ({effort})" if effort else model
            slug = re.sub(r"[^a-z0-9]+", "-", f"{model}-{effort or ''}-{agent}".lower()).strip("-")
            row = {
                "slug": slug,
                "name": label,
                "model": model,
                "creator": agent,
                "score": acc,
                "date": dt,
                "cost_usd": cost,
            }
            if slug not in best_by_key or acc > best_by_key[slug]["score"]:
                best_by_key[slug] = row
        return sorted(best_by_key.values(), key=lambda x: (-x["score"], x["name"]))

    @staticmethod
    def _parse_arc_agi_html(html_text: str) -> List[Dict[str, Any]]:
        """Parse ARC-AGI public leaderboard HTML cards (ARC-AGI-1, ARC-AGI-2, ARC-AGI-3)."""
        if not html_text:
            return []
        import html as _html

        cards = re.findall(
            r'<div data-model-key="([^"]+)"[^>]*class="leaderboard-model-card[^"]*">(.*?)</div>\s*(?=<div data-model-key=|</div>)',
            html_text,
            re.S,
        )
        best_by_slug: Dict[str, Dict[str, Any]] = {}
        for mk_raw, body in cards:
            try:
                mk = json.loads(_html.unescape(mk_raw))
                org = str(mk[0]).strip() if len(mk) > 0 else ""
                model = str(mk[1]).strip() if len(mk) > 1 else ""
                dt = str(mk[2])[:10] if len(mk) > 2 else ""
            except Exception:
                continue
            if not model or "human" in model.lower() or "human" in org.lower():
                continue
            tds = [
                re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", td)).strip()
                for td in re.findall(r"<td[^>]*>(.*?)</td>", body, re.S)
            ]

            def _pct(val: str) -> Optional[float]:
                mm = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*%", val or "")
                return round(float(mm.group(1)), 2) if mm else None

            arc1 = _pct(tds[2]) if len(tds) > 2 else None
            arc2 = _pct(tds[3]) if len(tds) > 3 else None
            arc3 = _pct(tds[4]) if len(tds) > 4 else None
            if arc2 is None:
                continue
            slug = re.sub(r"[^a-z0-9]+", "-", f"{org}-{model}".lower()).strip("-")
            row = {
                "slug": slug,
                "name": model,
                "model": model,
                "creator": org,
                "score": arc2,
                "arc1": arc1,
                "arc3": arc3,
                "date": dt,
            }
            if slug not in best_by_slug or arc2 > best_by_slug[slug]["score"]:
                best_by_slug[slug] = row
        return sorted(best_by_slug.values(), key=lambda x: (-x["score"], x["name"]))

    @staticmethod
    def _parse_livebench_csv(csv_text: str, categories: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse LiveBench table.csv + categories.json into weighted global scores."""
        import csv as _csv
        import io as _io

        if not csv_text or not isinstance(categories, dict):
            return []
        weights = categories.get("_overall_weights") if isinstance(categories.get("_overall_weights"), dict) else {}
        cat_cols: List[Tuple[str, List[str], float]] = []
        for cat, cols in categories.items():
            if str(cat).startswith("_") or not isinstance(cols, list):
                continue
            try:
                w = float(weights.get(cat, 1.0))
            except (TypeError, ValueError):
                w = 1.0
            cat_cols.append((str(cat), [str(c) for c in cols], w))
        if not cat_cols:
            return []

        rows = list(_csv.DictReader(_io.StringIO(csv_text)))
        out: List[Dict[str, Any]] = []
        for r in rows:
            mid = str(r.get("model") or "").strip()
            if not mid:
                continue
            w_sum = 0.0
            v_sum = 0.0
            for _, cols, w in cat_cols:
                vals: List[float] = []
                for c in cols:
                    raw = r.get(c)
                    if raw not in (None, "", "—", "nan", "NaN"):
                        try:
                            vals.append(float(raw))
                        except ValueError:
                            pass
                if vals:
                    v_sum += (sum(vals) / len(vals)) * w
                    w_sum += w
            if w_sum <= 0:
                continue
            score = round(v_sum / w_sum, 2)
            slug = re.sub(r"[^a-z0-9]+", "-", mid.lower()).strip("-")
            out.append({
                "slug": slug,
                "name": humanize_model_id(mid),
                "model": mid,
                "creator": "",
                "score": score,
            })
        return sorted(out, key=lambda x: (-x["score"], x["name"]))

    def _scan_eval_leaderboards(
        self,
        baselines: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Monitor live frontier eval leaderboards (Terminal-Bench, ARC-AGI-2, LiveBench)
        and emit Top-20 benchmark cards whenever a new model enters or shifts significantly.
        """
        cards: List[Dict[str, Any]] = []
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        state: Dict[str, Any] = dict(baselines.get("eval_leaderboards") or {})
        last_checked = str(state.get("last_checked") or "").strip()
        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.EVAL_LEADERBOARDS_POLL_SECONDS:
                    self._record_source_health("eval-leaderboards", "ok")
                    return cards, False
            except Exception:
                pass

        ua_hdrs = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36"
        }
        boards_fetched: List[Tuple[str, str, str, str, str, List[Dict[str, Any]]]] = []
        errs: List[str] = []

        try:
            tb_html = _http_get_text(self.TERMINAL_BENCH_URL, timeout=16, extra_headers=ua_hdrs)
            tb_rows = self._parse_terminal_bench_html(tb_html)
            if tb_rows:
                boards_fetched.append((
                    "terminal-bench",
                    "Terminal-Bench — Agentic Coding · Top 20",
                    "tbench.ai",
                    "%",
                    self.TERMINAL_BENCH_URL,
                    tb_rows,
                ))
        except Exception as exc:
            errs.append(f"tbench:{type(exc).__name__}")

        try:
            arc_html = _http_get_text(self.ARC_AGI_URL, timeout=16, extra_headers=ua_hdrs)
            arc_rows = self._parse_arc_agi_html(arc_html)
            if arc_rows:
                boards_fetched.append((
                    "arc-agi-2",
                    "ARC-AGI-2 — Frontier Reasoning · Top 20",
                    "arcprize.org",
                    "%",
                    self.ARC_AGI_URL,
                    arc_rows,
                ))
        except Exception as exc:
            errs.append(f"arc:{type(exc).__name__}")

        try:
            lb_html = _http_get_text(self.LIVEBENCH_URL, timeout=14, extra_headers=ua_hdrs)
            js_m = re.search(r'src="(\./static/js/main\.[^"]+\.js)"', lb_html or "")
            if js_m:
                js_url = "https://livebench.ai/" + js_m.group(1).lstrip("./")
                lb_js = _http_get_text(js_url, timeout=16, extra_headers=ua_hdrs)
                rel_ids = re.findall(r'"(202[5-9]\d{4})"', lb_js or "")
                if rel_ids:
                    rel_id = sorted(set(rel_ids))[-1]
                    csv_txt = _http_get_text(
                        f"https://livebench.ai/data/{rel_id}/table.csv", timeout=14, extra_headers=ua_hdrs
                    )
                    cats = _http_get_json(
                        f"https://livebench.ai/data/{rel_id}/categories.json", timeout=14, extra_headers=ua_hdrs
                    )
                    lb_rows = self._parse_livebench_csv(csv_txt, cats)
                    if lb_rows:
                        boards_fetched.append((
                            "livebench",
                            f"LiveBench ({rel_id[:4]}-{rel_id[4:6]}-{rel_id[6:]}) · Top 20",
                            "livebench.ai",
                            "",
                            self.LIVEBENCH_URL,
                            lb_rows,
                        ))
        except Exception as exc:
            errs.append(f"livebench:{type(exc).__name__}")

        if not boards_fetched:
            self._record_source_health("eval-leaderboards", "failed", "; ".join(errs) or "empty")
            return cards, False

        boards_state: Dict[str, Any] = dict(state.get("boards") or {})
        for b_key, lb_title, source_domain, unit, url, entries in boards_fetched:
            prev_b = boards_state.get(b_key) if isinstance(boards_state.get(b_key), dict) else {}
            had_seed = bool(prev_b.get("scores"))
            prev_scores: Dict[str, float] = {
                str(k): float(v) for k, v in (prev_b.get("scores") or {}).items()
            }
            prev_ranks: Dict[str, int] = {
                str(k): int(v) for k, v in (prev_b.get("ranks") or {}).items()
            }

            top20: List[Dict[str, Any]] = []
            new_entries: List[Dict[str, Any]] = []
            shifted_entries: List[Dict[str, Any]] = []
            for rank_i, row in enumerate(entries[:20], start=1):
                slug = row["slug"]
                score = float(row["score"])
                is_new = had_seed and (slug not in prev_scores)
                old_rank = prev_ranks.get(slug)
                rank_delta = (old_rank - rank_i) if (had_seed and old_rank is not None) else 0
                old_score = prev_scores.get(slug)
                score_delta = round(score - old_score, 2) if (had_seed and old_score is not None) else 0.0
                lb_row = {
                    "rank": rank_i,
                    "name": row["name"],
                    "slug": slug,
                    "creator": row.get("creator") or "",
                    "score": score,
                    "is_new": is_new,
                    "delta": rank_delta,
                }
                top20.append(lb_row)
                if is_new:
                    new_entries.append(lb_row)
                elif had_seed and abs(score_delta) >= 0.5:
                    shifted_entries.append({**lb_row, "score_delta": score_delta})

            boards_state[b_key] = {
                "ranks": {r["slug"]: r["rank"] for r in top20},
                "scores": {e["slug"]: float(e["score"]) for e in entries[:80]},
                "updated_at": now_iso,
            }

            if (not had_seed) or new_entries or shifted_entries:
                highlight = (new_entries or shifted_entries or top20)[0]
                sig_src = ",".join(f"{r['slug']}:{r['score']}" for r in top20[:8])
                sig = hashlib.sha256(f"{b_key}:{sig_src}".encode("utf-8")).hexdigest()[:8]
                models_list = [
                    {
                        "id": r["name"],
                        "name": f"{r['name']} (#{r['rank']} · {r['score']:.2f}{unit})",
                    }
                    for r in (new_entries or shifted_entries or top20[:3])[:6]
                ]
                if not had_seed:
                    sub = f"Top 20 snapshot · #1 {top20[0]['name']} ({top20[0]['score']:.2f}{unit})"
                elif new_entries:
                    sub = f"New Top 20 entry: {highlight['name']} (#{highlight['rank']} · {highlight['score']:.2f}{unit})"
                else:
                    sd = highlight.get("score_delta", 0.0)
                    sub = f"Score shift: {highlight['name']} (#{highlight['rank']} · {highlight['score']:.2f}{unit}, {sd:+.2f})"
                cards.append({
                    "id": f"eval-lb-{b_key}-{sig}",
                    "category": "benchmark",
                    "scanner": "eval-leaderboards",
                    "header": f"LIVE EVAL LEADERBOARD · {source_domain.upper()}",
                    "title": lb_title,
                    "subtitle": sub,
                    "build_label": lb_title.split("—")[0].strip(),
                    "build_transition": f"#{highlight['rank']} ({highlight['score']:.2f}{unit})",
                    "models": models_list,
                    "leaderboard_title": lb_title,
                    "leaderboard_source": source_domain,
                    "leaderboard_unit": unit,
                    "leaderboard_top20": top20,
                    "evidence": url.replace("https://", ""),
                    "source_text": f"official {lb_title.split('—')[0].strip()} public leaderboard ({source_domain}).",
                    "disclaimer_1": f"Data attribution: {source_domain}.",
                    "disclaimer_2": "",
                    "provider_name": "EVAL LEADERBOARD",
                    "provider_slug": "benchmark",
                    "accent_color": "#7c3aed",
                    "links": [{"label": lb_title.split("·")[0].strip(), "url": url}],
                    "detected_at": now_iso,
                    "backfill": not had_seed,
                })

        state["boards"] = boards_state
        state["last_checked"] = now_iso
        baselines["eval_leaderboards"] = state
        self._record_source_health("eval-leaderboards", "ok", f"{len(boards_fetched)}/3 boards")
        return cards, True

    def _run_parallel_subscanners(
        self,
        baselines: Dict[str, Any],
        tasks: List[Tuple[str, Callable[[Dict[str, Any]], Tuple[List[Dict[str, Any]], bool]]]],
        max_workers: int,
        log_prefix: str,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Run independent sub-scanners concurrently on isolated baseline copies, then deterministically merge deltas."""
        orig_digests = {k: _json_key_digest(v) for k, v in baselines.items()}

        def _exec(item: Tuple[str, Callable[[Dict[str, Any]], Tuple[List[Dict[str, Any]], bool]]]):
            t_name, t_fn = item
            sub_b = copy.deepcopy(baselines)
            try:
                c_list, ch = t_fn(sub_b)
                return t_name, c_list, ch, sub_b, None
            except Exception as exc:
                return t_name, [], False, sub_b, exc

        all_cards: List[Dict[str, Any]] = []
        any_changed = False
        with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(tasks)))) as pool:
            results = list(pool.map(_exec, tasks))

        for t_name, c_list, ch, sub_b, exc in results:
            if exc is not None:
                print(f"[{log_prefix}] {t_name} failed: {exc}")
                continue
            all_cards.extend(c_list)
            if ch:
                any_changed = True
                for removed_k in set(orig_digests.keys()) - set(sub_b.keys()):
                    baselines.pop(removed_k, None)
                for k, v in sub_b.items():
                    if _json_key_digest(v) != orig_digests.get(k):
                        baselines[k] = v
        return all_cards, any_changed

    def _scan_cloud_billing_pair(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        c1, ch1 = self._scan_cloud_billing_skus(baselines, known_canon)
        c2, ch2 = self._scan_public_cloud_billing_skus(baselines, known_canon)
        return [*c1, *c2], (ch1 or ch2)

    @classmethod
    def _parse_chatgpt_workspace_permissions(cls, html_text: str) -> Dict[str, Any]:
        """Parse chatgpt.workspace.model.* permissions and Statsig config 3583985244 version."""
        raw_tails = sorted(
            {
                m.strip('."\\\'')
                for m in cls.CHATGPT_WORKSPACE_PERM_RE.findall(html_text or "")
                if m.strip('."\\\'')
            }
        )
        canonical_names: Dict[str, str] = {}
        caps_by_lower: Dict[str, Set[str]] = {}
        for tail in raw_tails:
            mt = cls.CHATGPT_WORKSPACE_TAIL_RE.match(tail)
            if not mt:
                continue
            model_id, cap = mt.group(1).strip(), mt.group(2).strip()
            low = model_id.lower()
            if not model_id or low in cls.CHATGPT_WORKSPACE_GENERIC_SLUGS:
                continue
            canonical_names.setdefault(low, model_id)
            caps_by_lower.setdefault(low, set()).add(cap)

        models = {
            canonical_names[low]: sorted(caps)
            for low, caps in sorted(caps_by_lower.items())
        }
        ver_match = cls.CHATGPT_WORKSPACE_CONFIG_VER_RE.search(html_text or "")
        config_version = int(ver_match.group(1)) if ver_match else None
        return {
            "config_version": config_version,
            "total_keys": len(raw_tails),
            "models": models,
        }

    def _scan_chatgpt_workspace_registry(
        self,
        baselines: Dict[str, Any],
        fast_only: bool = False,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor ChatGPT's live Statsig workspace model permissions for staged/scrubbed OpenAI IDs & tiers."""
        state = dict(baselines.get("chatgpt_workspace_registry") or {})
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        if fast_only and state.get("last_checked"):
            try:
                prev_dt = datetime.fromisoformat(str(state["last_checked"]).replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.CHATGPT_WORKSPACE_POLL_SECONDS:
                    return [], False
            except Exception:
                pass

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Cache-Control": "no-cache",
        }
        parsed: Optional[Dict[str, Any]] = None
        used_url = ""
        last_err = ""
        for url in self.CHATGPT_WORKSPACE_URLS:
            try:
                html_text = _http_get_text(url, timeout=12, extra_headers=headers)
                cand = self._parse_chatgpt_workspace_permissions(html_text)
                if len(cand.get("models") or {}) >= 5:
                    parsed = cand
                    used_url = url
                    break
                last_err = f"{url} yielded {len(cand.get('models') or {})} workspace models"
            except Exception as exc:
                last_err = f"{url}: {type(exc).__name__}"

        if parsed is None:
            self._record_source_health(
                "chatgpt-workspace",
                "degraded",
                last_err or "too few workspace models",
            )
            return [], False

        curr_models: Dict[str, List[str]] = dict(parsed.get("models") or {})
        curr_ver: Optional[int] = parsed.get("config_version")
        total_keys = int(parsed.get("total_keys") or 0)
        curr_caps = sorted({c for caps in curr_models.values() for c in caps})

        prev_seen_models: Set[str] = {str(m).lower() for m in (state.get("seen_models") or [])}
        prev_seen_caps: Set[str] = {str(c) for c in (state.get("seen_capabilities") or [])}
        prev_ver = state.get("config_version")
        raw_recent = dict(state.get("recent_additions") or {})
        had_seed = bool(prev_seen_models)

        if had_seed:
            anchor_pool = sorted(str(k).lower() for k in (state.get("models") or {}).keys())
            if not anchor_pool:
                anchor_pool = sorted(prev_seen_models)
            anchors = set(anchor_pool[:15])
            ok_ctrl, ctrl_reason = verify_positive_control(
                {m.lower() for m in curr_models},
                anchors,
                min_ratio=0.5,
            )
            if not ok_ctrl:
                self._record_source_health("chatgpt-workspace", "blind", ctrl_reason)
                return [], False

        cutoff = now_dt - timedelta(days=7)
        recent_additions: Dict[str, Dict[str, Any]] = {}
        for k, rec in raw_recent.items():
            if not isinstance(rec, dict):
                continue
            try:
                added_dt = datetime.fromisoformat(str(rec.get("added_at") or "").replace("Z", "+00:00"))
                if added_dt.tzinfo is None:
                    added_dt = added_dt.replace(tzinfo=timezone.utc)
                if added_dt >= cutoff:
                    recent_additions[str(k).lower()] = rec
            except Exception:
                continue

        cards: List[Dict[str, Any]] = []
        ver_suffix = f" v{curr_ver}" if curr_ver is not None else ""
        used_slug = used_url.replace("https://", "")
        ev_tail = f"Statsig 3583985244{ver_suffix}, {total_keys} keys"

        if had_seed:
            new_models = [
                m for m in curr_models
                if m.lower() not in prev_seen_models and not is_legacy_model_id(m)
            ]
            reported_new_caps: Set[str] = set()
            if new_models:
                new_caps = sorted(
                    {
                        c
                        for m in new_models
                        for c in curr_models[m]
                        if c not in prev_seen_caps and (c.startswith("reasoning.") or c.startswith("speed."))
                    }
                )
                reported_new_caps.update(new_caps)
                first_perm_cnt = len(curr_models[new_models[0]])
                perm_note = f"{first_perm_cnt} workspace perms"
                if curr_ver is not None:
                    perm_note += f" · Statsig 3583985244 v{curr_ver}"
                extra_notes = [perm_note]
                if new_caps:
                    extra_notes.append(f"New tier: {', '.join(new_caps[:3])}")
                sig_src = ",".join(sorted(m.lower() for m in new_models))
                sig = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:10]
                cards.append(
                    {
                        "id": f"chatgpt-workspace-{sig}",
                        "category": "leak",
                        "scanner": "chatgpt-workspace",
                        "header": "CHATGPT WORKSPACE REGISTRY · OPENAI",
                        "title": f"New OpenAI Model(s) in ChatGPT Workspace Registry: {', '.join(new_models[:3])}",
                        "subtitle": f"Staged in ChatGPT Enterprise/Codex workspace permissions ({used_slug}).",
                        "models": [{"id": m, "name": humanize_model_id(m)} for m in new_models[:8]],
                        "extra_notes": extra_notes,
                        "evidence": f"{used_slug} ({ev_tail})",
                        "source_text": "ChatGPT Enterprise/Codex Statsig workspace permission registry.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": "OPENAI",
                        "provider_slug": "openai",
                        "accent_color": "#10b981",
                        "links": [{"label": "ChatGPT Codex Enterprise", "url": used_url}],
                        "detected_at": now_iso,
                    }
                )
                for m in new_models:
                    recent_additions[m.lower()] = {
                        "id": m,
                        "added_at": now_iso,
                        "perm_count": len(curr_models[m]),
                    }

            cap_additions: List[Tuple[str, str]] = [
                (m, c)
                for m, caps in curr_models.items()
                if m.lower() in prev_seen_models
                for c in caps
                if c not in prev_seen_caps
                and c not in reported_new_caps
                and (c.startswith("reasoning.") or c.startswith("speed."))
            ]
            if cap_additions:
                cap_sig_src = ",".join(f"{m.lower()}:{c}" for m, c in sorted(cap_additions))
                cap_sig = hashlib.sha256(cap_sig_src.encode("utf-8")).hexdigest()[:10]
                cap_note = (
                    f"Statsig 3583985244 v{curr_ver} · {total_keys} keys"
                    if curr_ver is not None
                    else f"{total_keys} workspace keys"
                )
                cards.append(
                    {
                        "id": f"chatgpt-workspace-cap-{cap_sig}",
                        "category": "leak",
                        "scanner": "chatgpt-workspace",
                        "card_headline": "New OpenAI Capability",
                        "header": "CHATGPT WORKSPACE REGISTRY · OPENAI",
                        "title": f"New OpenAI Capability in ChatGPT Workspace Registry: {', '.join(c for _, c in cap_additions[:3])}",
                        "subtitle": f"New reasoning/speed permission tier(s) staged in ChatGPT workspace permissions ({used_slug}).",
                        "models": [{"id": f"{m}.{c}", "name": f"{m} ({c})"} for m, c in cap_additions[:6]],
                        "extra_notes": [cap_note],
                        "evidence": f"{used_slug} ({ev_tail})",
                        "source_text": "ChatGPT Enterprise/Codex Statsig workspace permission registry.",
                        "disclaimer_1": "",
                        "disclaimer_2": "",
                        "provider_name": "OPENAI",
                        "provider_slug": "openai",
                        "accent_color": "#10b981",
                        "links": [{"label": "ChatGPT Codex Enterprise", "url": used_url}],
                        "detected_at": now_iso,
                    }
                )

            if len(curr_models) >= 10:
                curr_lower = {m.lower() for m in curr_models}
                scrubbed_keys = [k for k in recent_additions if k not in curr_lower]
                if scrubbed_keys:
                    scrub_ids = [str(recent_additions[k].get("id") or k) for k in scrubbed_keys]
                    scrub_sig_src = ",".join(sorted(s.lower() for s in scrub_ids)) + f":{curr_ver}"
                    scrub_sig = hashlib.sha256(scrub_sig_src.encode("utf-8")).hexdigest()[:10]
                    scrub_note = (
                        f"Removed from ChatGPT workspace registry · Statsig v{prev_ver} -> v{curr_ver}"
                        if prev_ver is not None and curr_ver is not None
                        else "Removed from ChatGPT workspace registry"
                    )
                    cards.append(
                        {
                            "id": f"chatgpt-workspace-scrub-{scrub_sig}",
                            "category": "leak",
                            "scanner": "chatgpt-workspace",
                            "card_headline": "OpenAI Model Scrubbed",
                            "header": "CHATGPT WORKSPACE REGISTRY · OPENAI",
                            "title": f"OpenAI Scrubbed Staged Model(s): {', '.join(scrub_ids[:3])}",
                            "subtitle": f"Recently staged model ID(s) removed from ChatGPT workspace permissions ({used_slug}).",
                            "models": [{"id": s, "name": humanize_model_id(s)} for s in scrub_ids[:6]],
                            "extra_notes": [scrub_note],
                            "evidence": f"{used_slug} ({ev_tail})",
                            "source_text": "ChatGPT Enterprise/Codex Statsig workspace permission registry.",
                            "disclaimer_1": "",
                            "disclaimer_2": "",
                            "provider_name": "OPENAI",
                            "provider_slug": "openai",
                            "accent_color": "#10b981",
                            "links": [{"label": "ChatGPT Codex Enterprise", "url": used_url}],
                            "detected_at": now_iso,
                        }
                    )
                    for k in scrubbed_keys:
                        recent_additions.pop(k, None)

        baselines["chatgpt_workspace_registry"] = {
            "config_version": curr_ver,
            "total_keys": total_keys,
            "models": curr_models,
            "seen_models": sorted(prev_seen_models | {m.lower() for m in curr_models}),
            "seen_capabilities": sorted(prev_seen_caps | set(curr_caps)),
            "recent_additions": recent_additions,
            "last_checked": now_iso,
        }
        ver_label = f"v{curr_ver}" if curr_ver is not None else "v?"
        self._record_source_health(
            "chatgpt-workspace",
            "ok",
            f"{len(curr_models)} models / {total_keys} keys ({ver_label})",
        )
        return cards, True

    @classmethod
    def _is_novel_docker_model_tag(cls, tag: str, known_canon: Set[str]) -> bool:
        """
        Return True only when a Docker Hub image tag references a genuinely unreleased model,
        not a dev/CUDA/GPU/quant/commit-hash container for an already-released model
        (e.g. `glm53-fp8kv-rubin-c569263` or `dev-cu13-glm53-flash-agentx`).
        """
        if not tag or not cls.DOCKER_HUB_MODEL_TAG_RE.search(tag):
            return False
        if is_legacy_model_id(tag) or _canonical_model_slug(tag) in known_canon:
            return False
        raw_tokens = [tok for tok in re.split(r"[-_.:]+", tag.strip().lower()) if tok]
        core_tokens = [tok for tok in raw_tokens if not cls._DOCKER_INFRA_TOKEN_RE.match(tok)]
        if not core_tokens:
            return False
        # Normalize compact prefixes like dsv41 -> deepseek-v41 before canonicalizing
        norm_tokens: List[str] = []
        for tok in core_tokens:
            if re.match(r"^ds(?:v?\d|r\d)", tok):
                norm_tokens.append("deepseek-" + tok[2:])
            else:
                norm_tokens.append(tok)
        core_slug = "-".join(norm_tokens)
        # Must still match a model family AND carry a version digit (avoid bare family tags like "qwen-dev")
        if not cls.DOCKER_HUB_MODEL_TAG_RE.search(core_slug) or not re.search(r"\d", core_slug):
            return False
        if is_legacy_model_id(core_slug):
            return False
        core_canon = _canonical_model_slug(core_slug)
        if not core_canon or core_canon in known_canon:
            return False
        # Also check progressively shorter prefix slices (e.g. glm53-flash-custom -> glm53flash / glm53)
        for cut in range(len(norm_tokens) - 1, 0, -1):
            prefix_slug = "-".join(norm_tokens[:cut])
            if not re.search(r"\d", prefix_slug):
                break
            pref_canon = _canonical_model_slug(prefix_slug)
            if pref_canon in known_canon:
                trailing = norm_tokens[cut:]
                if all(t not in cls._GITHUB_SCRUB_REAL_TIER_TOKENS for t in trailing):
                    return False
        return True

    @classmethod
    def _is_known_base_deployment_alias(cls, mid: str, known_and_curr: Set[str]) -> bool:
        """
        Return True when `mid` is a deployment/test/benchmark alias of an already-known or
        still-present model (e.g. `gpt-5-mini-fwd`, `gpt-5-mini-sources`, `deepseek-v41-flash-8`).
        """
        low = mid.strip().lower()
        if low in cls._GITHUB_SCRUB_PRODUCT_SLUGS:
            return True
        if re.match(r"^(?:gemini|claude|gpt|openai)-for-", low):
            return True
        if cls._GITHUB_SCRUB_TEST_ALIAS_SUFFIX_RE.search(low):
            return True
        # Reject synthetic QA/test abbreviations like gemini-cw-1, gemini-cw-200, gpt-qa-2
        short_m = cls._GITHUB_SCRUB_SHORT_TEST_CODE_RE.match(low)
        if short_m and short_m.group(1).lower() not in cls._GITHUB_SCRUB_ALLOWED_SHORT_SUBFAMILY:
            return True
        parts = [p for p in re.split(r"[-_]+", low) if p]
        if len(parts) >= 2:
            for cut in range(len(parts) - 1, 0, -1):
                prefix = "-".join(parts[:cut])
                if not re.search(r"\d", prefix):
                    continue
                pref_canon = _canonical_model_slug(prefix)
                if pref_canon and pref_canon in known_and_curr:
                    trailing = parts[cut:]
                    # Block numeric lane/GPU counts (-8, -16) and non-tier deployment suffixes
                    if all(
                        (t.isdigit() or t not in cls._GITHUB_SCRUB_REAL_TIER_TOKENS)
                        for t in trailing
                    ):
                        return True
        return False

    @classmethod
    def _extract_scrubbed_model_ids(
        cls,
        revisions: List[str],
        current_body: str,
        title: str,
        known_canon: Set[str],
    ) -> List[str]:
        """Return non-legacy, non-public frontier model IDs removed from older PR/issue revisions."""
        curr_text = f"{title or ''}\n{current_body or ''}"
        curr_ids = {m.lower() for m in extract_models_from_bytes(curr_text.encode("utf-8", "ignore"))}
        curr_canons = {_canonical_model_slug(m) for m in curr_ids}
        known_and_curr = known_canon | curr_canons
        scrubbed: Dict[str, str] = {}
        for rev in revisions:
            if not rev:
                continue
            # Strip LiteLLM/proxy YAML/JSON `model_name:` alias declarations (user-chosen test aliases)
            cleaned_rev = cls._GITHUB_SCRUB_YAML_ALIAS_LINE_RE.sub("", str(rev))
            for mid in extract_models_from_bytes(cleaned_rev.encode("utf-8", "ignore")):
                low = mid.lower()
                if low in curr_ids:
                    continue
                # In free-form GitHub PR prose, versionless <family>-<word> strings (e.g.
                # gemini-vertex, gemini-code, claude-bedrock, gpt-azure) are provider/product
                # slugs rather than model IDs; require either a version digit or explicit -eap.
                if not re.search(r"\d", low) and not (low.endswith("-eap") or "-eap-" in low):
                    continue
                canon = _canonical_model_slug(mid)
                if not canon or canon in known_and_curr:
                    continue
                if (
                    is_legacy_model_id(mid)
                    or cls._GITHUB_SCRUB_CODE_SUFFIX_RE.search(mid)
                    or cls._is_known_base_deployment_alias(mid, known_and_curr)
                ):
                    continue
                scrubbed.setdefault(low, mid)
        return sorted(scrubbed.values(), key=str.lower)

    @staticmethod
    def _github_graphql_query(
        query: str,
        variables: Dict[str, Any],
        token: str,
        timeout: int = 12,
    ) -> Dict[str, Any]:
        """Execute an authenticated query against GitHub's official GraphQL API."""
        payload = json.dumps({"query": query, "variables": variables}).encode("utf-8")
        req = urllib.request.Request(
            "https://api.github.com/graphql",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/vnd.github+json",
                "User-Agent": "ModelPulse-Tracker/2.0",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(_decode_http_body(resp).decode("utf-8", "replace"))

    def _scan_github_pr_scrubs(
        self,
        baselines: Dict[str, Any],
        known_canon: Set[str],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor edited PRs/issues in high-alpha GitHub repos via GraphQL userContentEdits."""
        token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
        if not token:
            self._record_source_health("github-pr-scrub", "skipped", "missing_github_token")
            return [], False

        state = dict(baselines.get("github_scrub_watch") or {})
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        last_checked = str(state.get("last_checked") or "").strip()
        is_bootstrap = not bool(last_checked)

        if last_checked:
            try:
                prev_dt = datetime.fromisoformat(last_checked.replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now_dt - prev_dt).total_seconds() < self.GITHUB_SCRUB_POLL_SECONDS:
                    return [], False
            except Exception:
                pass

        graphql_query = """
        query($owner: String!, $name: String!) {
          repository(owner: $owner, name: $name) {
            pullRequests(first: 12, orderBy: {field: UPDATED_AT, direction: DESC}) {
              nodes {
                number
                title
                url
                updatedAt
                body
                userContentEdits(first: 6) {
                  totalCount
                  nodes {
                    editedAt
                    diff
                  }
                }
              }
            }
            issues(first: 8, orderBy: {field: UPDATED_AT, direction: DESC}) {
              nodes {
                number
                title
                url
                updatedAt
                body
                userContentEdits(first: 6) {
                  totalCount
                  nodes {
                    editedAt
                    diff
                  }
                }
              }
            }
          }
        }
        """

        def _fetch_repo(spec: Tuple[str, str]) -> Tuple[str, str, Optional[Dict[str, Any]], Optional[str]]:
            owner, name = spec
            try:
                doc = self._github_graphql_query(
                    graphql_query,
                    {"owner": owner, "name": name},
                    token=token,
                    timeout=12,
                )
                if not isinstance(doc, dict):
                    return owner, name, None, "invalid_graphql_response"
                if doc.get("errors"):
                    first_err = doc["errors"][0]
                    msg = str(first_err.get("message") if isinstance(first_err, dict) else first_err)
                    return owner, name, None, msg[:80]
                return owner, name, doc, None
            except Exception as exc:
                code = getattr(exc, "code", None)
                reason = f"{type(exc).__name__} (HTTP {code})" if code else type(exc).__name__
                return owner, name, None, reason

        repo_results: List[Tuple[str, str, Optional[Dict[str, Any]], Optional[str]]] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            for res in pool.map(_fetch_repo, self.GITHUB_SCRUB_WATCH_REPOS):
                repo_results.append(res)

        seen_events: Set[str] = {str(e) for e in (state.get("seen_events") or []) if str(e).strip()}
        cards: List[Dict[str, Any]] = []
        succeeded = 0
        last_err = ""

        for owner, name, doc, err in repo_results:
            if err or doc is None:
                last_err = err or "graphql_error"
                continue
            repo_obj = ((doc.get("data") or {}).get("repository")) if isinstance(doc.get("data"), dict) else None
            if not isinstance(repo_obj, dict):
                last_err = "missing_repository_data"
                continue
            succeeded += 1

            combined_items: List[Dict[str, Any]] = []
            for conn_key in ("pullRequests", "issues"):
                conn = repo_obj.get(conn_key)
                if isinstance(conn, dict) and isinstance(conn.get("nodes"), list):
                    for node in conn["nodes"]:
                        if isinstance(node, dict):
                            combined_items.append(node)

            for item in combined_items:
                number = item.get("number")
                if not number:
                    continue
                edits_obj = item.get("userContentEdits") if isinstance(item.get("userContentEdits"), dict) else {}
                nodes = [n for n in (edits_obj.get("nodes") or []) if isinstance(n, dict)]
                total_count = int(edits_obj.get("totalCount") or len(nodes))
                if total_count < 2 or len(nodes) < 2:
                    continue

                older_revs = [str(n.get("diff") or "") for n in nodes[1:] if n and n.get("diff")]
                if not older_revs:
                    continue

                title = str(item.get("title") or "").strip()
                body = str(item.get("body") or "")
                scrubbed = self._extract_scrubbed_model_ids(older_revs, body, title, known_canon)
                if not scrubbed:
                    continue

                fresh_scrubbed: List[str] = []
                for mid in scrubbed:
                    ev_key = f"{owner}/{name}#{number}:{mid.lower()}"
                    if ev_key not in seen_events:
                        seen_events.add(ev_key)
                        fresh_scrubbed.append(mid)

                if is_bootstrap or not fresh_scrubbed:
                    continue

                inf = infer_provider(fresh_scrubbed[0])
                slug = str(inf.get("slug") or "")
                if slug in ("", "unknown", "openrouter", "opensource"):
                    prov_upper, prov_slug, prov_color, prov_title = self._GITHUB_SCRUB_OWNER_PROVIDER.get(
                        owner.lower(),
                        ("OPEN SOURCE", "opensource", "#34d399", "AI"),
                    )
                else:
                    prov_upper = str(inf.get("name") or slug.upper())
                    prov_slug = slug
                    prov_color = str(inf.get("color") or "#10b981")
                    prov_title = self._GITHUB_SCRUB_SLUG_DISPLAY.get(slug, prov_upper.title())

                latest_edit_at = str(nodes[0].get("editedAt") or item.get("updatedAt") or now_iso)
                edit_stamp = latest_edit_at[:16].replace("T", " ") if len(latest_edit_at) >= 16 else latest_edit_at
                item_url = str(item.get("url") or f"https://github.com/{owner}/{name}/issues/{number}")
                sig_src = f"{owner}/{name}#{number}:{','.join(m.lower() for m in fresh_scrubbed)}"
                sig = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:10]

                card_payload: Dict[str, Any] = {
                    "id": f"gh-scrub-{sig}",
                    "category": "leak",
                    "scanner": "github-pr-scrub",
                    "card_headline": f"Scrubbed {prov_title} Model ID",
                    "header": f"GITHUB PR EDIT SCRUB · {prov_upper}",
                    "title": f"Model ID Scrubbed from {owner}/{name} #{number}: {', '.join(fresh_scrubbed[:3])}",
                    "subtitle": f"Appeared in an earlier revision of {owner}/{name} #{number} and was edited out of the current body.",
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in fresh_scrubbed[:6]],
                    "card_notes": [
                        f"Repo: {owner}/{name} #{number}",
                        f"Edited: {edit_stamp} UTC",
                    ],
                    "evidence": f"github.com/{owner}/{name}#{number} (GraphQL userContentEdits)",
                    "source_text": "public GitHub issue/PR edit history via GitHub GraphQL API.",
                    "disclaimer_1": "",
                    "disclaimer_2": "",
                    "provider_name": prov_upper,
                    "provider_slug": prov_slug,
                    "accent_color": prov_color,
                    "links": [{"label": f"{owner}/{name} #{number}", "url": item_url}],
                    "detected_at": now_iso,
                }
                if owner.lower() not in self.GITHUB_SCRUB_FIRST_PARTY_OWNERS:
                    card_payload["skip_discord"] = True
                cards.append(card_payload)

        if succeeded == 0:
            self._record_source_health("github-pr-scrub", "degraded", last_err or "all_repos_failed")
            return [], False

        baselines["github_scrub_watch"] = {
            "seen_events": sorted(seen_events)[-500:],
            "last_checked": now_iso,
        }
        self._record_source_health(
            "github-pr-scrub",
            "ok",
            f"{succeeded}/{len(self.GITHUB_SCRUB_WATCH_REPOS)} repos",
        )
        return cards, True

    def scan_fast(self) -> List[Dict[str, Any]]:
        """Fast-lane poll (~0.5-1.5s): concurrent live JSON /models APIs, Design Arena, and public gateways."""
        baselines = _load_baselines()
        known_canon = (
            {_canonical_model_slug(k) for k in baselines.get("litellm_keys", [])}
            | {_canonical_model_slug(k) for k in baselines.get("models_dev", [])}
            | {_canonical_model_slug(k) for k in baselines.get("openrouter_models_v2", [])}
        )
        tasks: List[Tuple[str, Callable[[Dict[str, Any]], Tuple[List[Dict[str, Any]], bool]]]] = [
            ("provider-apis", lambda b: self._scan_live_provider_apis(b, fast_only=True)),
            ("design-arena", lambda b: self._scan_design_arena(b)),
            ("gateways", lambda b: self._scan_public_gateways(b, known_canon)),
            ("chatgpt-workspace", lambda b: self._scan_chatgpt_workspace_registry(b, fast_only=True)),
        ]
        all_cards, any_changed = self._run_parallel_subscanners(
            baselines, tasks, max_workers=4, log_prefix="HighAlphaScanner:fast"
        )
        if any_changed:
            _save_baselines(baselines)
        return all_cards

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        known_canon = (
            {_canonical_model_slug(k) for k in baselines.get("litellm_keys", [])}
            | {_canonical_model_slug(k) for k in baselines.get("models_dev", [])}
            | {_canonical_model_slug(k) for k in baselines.get("openrouter_models_v2", [])}
        )
        tasks: List[Tuple[str, Callable[[Dict[str, Any]], Tuple[List[Dict[str, Any]], bool]]]] = [
            ("cloud-billing", lambda b: self._scan_cloud_billing_pair(b, known_canon)),
            ("factory-droid-cli", lambda b: self._scan_factory_droid_cli(b, known_canon)),
            ("amp-cli", lambda b: self._scan_amp_cli(b, known_canon)),
            ("provider-apis", lambda b: self._scan_live_provider_apis(b)),
            ("design-arena", lambda b: self._scan_design_arena(b)),
            ("artificial-analysis", lambda b: self._scan_artificial_analysis(b)),
            ("eval-leaderboards", lambda b: self._scan_eval_leaderboards(b)),
            ("vertex-ai-quotas", lambda b: self._scan_vertex_ai_quotas(b, known_canon)),
            ("web-bundles", lambda b: self._scan_google_web_bundles(b)),
            ("gateways", lambda b: self._scan_public_gateways(b, known_canon)),
            ("chatgpt-workspace", lambda b: self._scan_chatgpt_workspace_registry(b, fast_only=False)),
            ("ide-builds", lambda b: self._scan_ide_desktop_builds(b, known_canon)),
            ("copilot-cli", lambda b: self._scan_copilot_cli_releases(b, known_canon)),
            ("engine-prs", lambda b: self._scan_inference_engine_prs(b, known_canon)),
            # github-pr-scrub permanently disabled (free-form PR edit prose caused repeated false alerts)
            ("github-code-leaks", lambda b: self._scan_github_global_code_leaks(b, known_canon)),
            ("provider-openapi", lambda b: self._scan_provider_openapi_specs(b, known_canon)),
            ("google-schema-radar", lambda b: self._scan_google_discovery_schemas(b, known_canon)),
            ("docker-hub-tags", lambda b: self._scan_docker_hub_tags(b, known_canon)),
            ("cloud-catalogs", lambda b: self._scan_cloud_model_catalogs(b, known_canon)),
            ("media-benchmarks", lambda b: self._scan_media_labs_and_benchmarks(b, known_canon)),
            ("lab-newsrooms", lambda b: self._scan_lab_newsrooms(b)),
            ("official-changelogs", lambda b: self._scan_official_changelogs(b)),
            ("modelscope-hub", lambda b: self._scan_modelscope_orgs(b, known_canon)),
        ]
        all_cards, any_changed = self._run_parallel_subscanners(
            baselines, tasks, max_workers=8, log_prefix="HighAlphaScanner"
        )
        if any_changed:
            _save_baselines(baselines)
        return all_cards
