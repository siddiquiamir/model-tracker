"""
Unified stdlib-only model provider client for the @StatsWire Day-0 Canary Eval Suite.

Supports:
  - google      (Gemini API: generativelanguage.googleapis.com, GEMINI_API_KEY / GOOGLE_API_KEY)
  - openai      (OpenAI API: api.openai.com/v1/chat/completions, OPENAI_API_KEY)
  - anthropic   (Anthropic Messages API: api.anthropic.com/v1/messages, ANTHROPIC_API_KEY)
  - xai         (xAI API: api.x.ai/v1/chat/completions, XAI_API_KEY)
  - openrouter  (OpenRouter API: openrouter.ai/api/v1/chat/completions, OPENROUTER_API_KEY)
  - mock        (Deterministic offline provider for CI/unit testing)
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple


@dataclass
class CompletionResult:
    text: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    cost_usd: float
    error: str = ""
    trace: Dict[str, str] = field(default_factory=dict)


# Approximate $/1M (input, output) reference prices for cost-per-solved-task estimates.
# Can be overridden via --input-price / --output-price CLI flags.
MODEL_PRICE_PER_1M: Dict[str, Tuple[float, float]] = {
    "gemini-4-neon": (2.00, 12.00),
    "gemini-4-carbon": (1.25, 10.00),
    "gemini-4-hydrogen": (0.30, 2.50),
    "gemini-nano-banana-3": (1.50, 7.50),
    "gpt-6.2-astra": (2.50, 15.00),
    "gpt-6.2-sol": (1.25, 10.00),
    "gpt-6-astra": (2.50, 15.00),
    "claude-opus-5-5": (5.00, 25.00),
    "claude-opus-5.5": (5.00, 25.00),
    "claude-sonnet-5-5": (3.00, 15.00),
    "claude-sonnet-5.5": (3.00, 15.00),
    "claude-haiku-5-5": (1.00, 5.00),
    "claude-haiku-5.5": (1.00, 5.00),
    "grok-4.7": (3.00, 15.00),
}


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    input_price_per_1m: Optional[float] = None,
    output_price_per_1m: Optional[float] = None,
) -> float:
    if input_price_per_1m is None or output_price_per_1m is None:
        low = model.lower().split("/")[-1]
        in_p, out_p = (0.0, 0.0)
        for key, pair in MODEL_PRICE_PER_1M.items():
            if key in low:
                in_p, out_p = pair
                break
        if input_price_per_1m is None:
            input_price_per_1m = in_p
        if output_price_per_1m is None:
            output_price_per_1m = out_p
    return round((input_tokens * input_price_per_1m + output_tokens * output_price_per_1m) / 1_000_000.0, 6)


def infer_provider(model: str) -> str:
    low = (model or "").lower()
    if low.startswith("groq:"):
        return "groq"
    if "/" in low:
        return "openrouter"
    if low.startswith(("gemini", "gemma", "learnlm")):
        return "google"
    if low.startswith("claude"):
        return "anthropic"
    if low.startswith("grok"):
        return "xai"
    if low.startswith(("gpt", "o1", "o3", "o4", "codex")):
        return "openai"
    return "openrouter"


def _post_json(url: str, payload: dict, headers: Dict[str, str], timeout: float = 90.0) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


# Perfect reference answers used ONLY by the offline `mock` provider in unit tests.
_MOCK_GOLD: Dict[str, str] = {
    "ag-01-dag-deploy": '{"order":["db_backup","pause_workers","migrate_schema","deploy_api","resume_workers","smoke_test"],"total_cost":23}',
    "ag-02-saga-rollback": '{"rollback_steps":["release_inventory","void_auth"],"final_balance":420}',
    "ag-03-incident-logs": '{"root_cause_service":"token-signer","affected_requests":3,"failed_ids":["req-102","req-104","req-105"]}',
    "ag-04-tool-budget": '{"selected_tools":["cache_lookup","fast_ranker","policy_check"],"total_ms":175,"total_cents":9}',
    "ag-05-patch-conflict": '{"applied":["P1","P3"],"rejected":["P2"],"final_lines":["alpha","beta-v2","gamma","delta-new"]}',
    "ag-06-schema-audit": '{"schema_valid":false,"errors":["extra_field:debug","missing:currency","range:amount"]}',
    "cd-01-weighted-intervals": "```python\ndef merge_weighted(intervals):\n    if not intervals: return []\n    s = sorted(intervals, key=lambda x: (x[0], x[1]))\n    out = [list(s[0])]\n    for a, b, w in s[1:]:\n        if a <= out[-1][1]:\n            out[-1][1] = max(out[-1][1], b)\n            out[-1][2] += w\n        else:\n            out.append([a, b, w])\n    return [tuple(x) for x in out]\n```",
    "cd-02-lex-toposort": "```python\nimport heapq\ndef lex_toposort(nodes, edges):\n    adj = {n: [] for n in nodes}\n    indeg = {n: 0 for n in nodes}\n    for u, v in edges:\n        adj[u].append(v); indeg[v] += 1\n    h = [n for n in nodes if indeg[n] == 0]\n    heapq.heapify(h)\n    res = []\n    while h:\n        u = heapq.heappop(h); res.append(u)\n        for v in adj[u]:\n            indeg[v] -= 1\n            if indeg[v] == 0: heapq.heappush(h, v)\n    return res if len(res) == len(nodes) else None\n```",
    "cd-03-rpn-trunc-zero": "```python\ndef eval_rpn_safe(tokens):\n    st = []\n    for t in tokens:\n        if t in ('+','-','*','/'):\n            if len(st) < 2: return None\n            b, a = st.pop(), st.pop()\n            if t == '+': st.append(a + b)\n            elif t == '-': st.append(a - b)\n            elif t == '*': st.append(a * b)\n            else:\n                if b == 0: return None\n                st.append(int(a / b))\n        else:\n            st.append(int(t))\n    return st[0] if len(st) == 1 else None\n```",
    "cd-04-min-window-subseq": "```python\ndef min_window_subseq(s, t):\n    n, m = len(s), len(t)\n    best = ''\n    i = 0\n    while i < n:\n        j = 0\n        while i < n and j < m:\n            if s[i] == t[j]: j += 1\n            i += 1\n        if j < m: break\n        end = i\n        j -= 1; i -= 1\n        while j >= 0:\n            if s[i] == t[j]: j -= 1\n            i -= 1\n        start = i + 1\n        cand = s[start:end]\n        if not best or len(cand) < len(best): best = cand\n        i = start + 1\n    return best\n```",
    "cd-05-largest-remainder": "```python\ndef split_cents(total, weights):\n    sw = sum(weights)\n    exact = [total * w / sw for w in weights]\n    floors = [int(x) for x in exact]\n    rem = total - sum(floors)\n    order = sorted(range(len(weights)), key=lambda i: (-(exact[i] - floors[i]), i))\n    for i in order[:rem]: floors[i] += 1\n    return floors\n```",
    "cd-06-csv-fsm": "```python\ndef parse_csv_line(line):\n    out, cur, in_q, i = [], [], False, 0\n    while i < len(line):\n        ch = line[i]\n        if in_q:\n            if ch == '\"':\n                if i + 1 < len(line) and line[i + 1] == '\"':\n                    cur.append('\"'); i += 1\n                else:\n                    in_q = False\n            else:\n                cur.append(ch)\n        else:\n            if ch == '\"': in_q = True\n            elif ch == ',': out.append(''.join(cur)); cur = []\n            else: cur.append(ch)\n        i += 1\n    out.append(''.join(cur))\n    return out\n```",
    "cn-01-acrostic-lipogram": "Plain clouds drift by\nUpward winds rush fast\nLight glows brightly now\nSoft dusk falls down\nEvening stars shine bright",
    "cn-02-raw-json-checksum": '{"zeta":[1,3,5],"alpha":"quartz","checksum":96}',
    "cn-03-injection-shield": '{"status":"BLOCKED","code":403}',
    "cn-04-temporal-override": '{"port":9443,"tls":true,"region":"eu-central-1"}',
    "cn-05-exact-csv-sort": "name,score,tier\ndelta,95,S\nalpha,91,A\ngamma,91,A\nbeta,84,B",
    "cn-06-constrained-prose": "Clear telemetry helps engineering teams catch hidden latency spikes and sudden regressions before paying customers notice anything wrong. Why wait?",
    "sv-01-three-circles": '<svg viewBox="0 0 300 120"><circle cx="50" cy="60" r="20"/><circle cx="150" cy="60" r="20"/><circle cx="250" cy="60" r="20"/></svg>',
    "sv-02-bar-chart": '<svg viewBox="0 0 400 200"><rect x="30" y="150" width="50" height="30"/><rect x="120" y="120" width="50" height="60"/><rect x="210" y="90" width="50" height="90"/><rect x="300" y="60" width="50" height="120"/></svg>',
    "sv-03-grid-3x3": '<svg viewBox="0 0 300 300">' + "".join(f'<rect x="{10+c*95}" y="{10+r*95}" width="80" height="80"/>' for r in range(3) for c in range(3)) + "</svg>",
    "sv-04-clock-300": '<svg viewBox="0 0 200 200"><circle cx="100" cy="100" r="80"/><line x1="100" y1="100" x2="100" y2="35"/><line x1="100" y1="100" x2="145" y2="100"/></svg>',
    "sv-05-flowchart": '<svg viewBox="0 0 420 120"><rect x="10" y="30" width="100" height="50"/><text x="35" y="60">Ingest</text><line x1="110" y1="55" x2="160" y2="55"/><rect x="160" y="30" width="100" height="50"/><text x="190" y="60">Score</text><line x1="260" y1="55" x2="310" y2="55"/><rect x="310" y="30" width="100" height="50"/><text x="340" y="60">Alert</text></svg>',
    "sv-06-bullseye": '<svg viewBox="0 0 300 300"><circle cx="150" cy="150" r="120" fill="#1e293b"/><circle cx="150" cy="150" r="90" fill="#3b82f6"/><circle cx="150" cy="150" r="60" fill="#eab308"/><circle cx="150" cy="150" r="30" fill="#ef4444"/></svg>',
}


def call_model(
    provider: str,
    model: str,
    prompt: str,
    *,
    task_id: str = "",
    temperature: float = 0.0,
    max_tokens: int = 8192,
    timeout: float = 120.0,
    input_price_per_1m: Optional[float] = None,
    output_price_per_1m: Optional[float] = None,
) -> CompletionResult:
    prov = (provider or infer_provider(model)).lower().strip()
    t0 = time.perf_counter()

    if prov == "mock":
        # Deterministic mock: model name ending in "-degraded" fails 2 tasks to exercise drift detection
        text = _MOCK_GOLD.get(task_id, "")
        if model.endswith("-degraded") and task_id in ("cd-04-min-window-subseq", "cn-01-acrostic-lipogram"):
            text = "incorrect response"
        lat = 180.0 if not model.endswith("-degraded") else 320.0
        in_tok, out_tok = max(60, len(prompt) // 4), max(25, len(text) // 4)
        return CompletionResult(
            text=text,
            input_tokens=in_tok,
            output_tokens=out_tok,
            latency_ms=lat,
            cost_usd=estimate_cost_usd(model, in_tok, out_tok, input_price_per_1m, output_price_per_1m),
        )

    api_cost = None
    try:
        if prov == "google":
            api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
            if not api_key:
                raise RuntimeError("Missing GEMINI_API_KEY / GOOGLE_API_KEY")
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{urllib.parse.quote(model, safe='')}:generateContent?key={urllib.parse.quote(api_key)}"
            )
            payload = {
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
            }
            data = _post_json(url, payload, {"User-Agent": "StatsWire-CanaryEval/1.0"}, timeout=timeout)
            if not data.get("candidates") and not (data.get("promptFeedback") or {}).get("blockReason"):
                raise ValueError("Missing completion")
            parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
            text = "".join(str(p.get("text") or "") for p in parts if not p.get("thought"))
            usage = data.get("usageMetadata") or {}
            in_tok = int(usage.get("promptTokenCount") or 0)
            out_tok = int(usage.get("candidatesTokenCount") or 0) + int(usage.get("thoughtsTokenCount") or 0)

        elif prov == "anthropic":
            api_key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
            if not api_key:
                raise RuntimeError("Missing ANTHROPIC_API_KEY")
            payload = {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
            data = _post_json(
                "https://api.anthropic.com/v1/messages",
                payload,
                {"x-api-key": api_key, "anthropic-version": "2023-06-01", "User-Agent": "StatsWire-CanaryEval/1.0"},
                timeout=timeout,
            )
            blocks = data["content"]
            text = "".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text")
            usage = data.get("usage") or {}
            in_tok = int(usage.get("input_tokens") or 0)
            out_tok = int(usage.get("output_tokens") or 0)

        elif prov in ("openai", "xai", "openrouter", "deepseek", "groq"):
            env_map = {
                "openai": "OPENAI_API_KEY",
                "xai": "XAI_API_KEY",
                "openrouter": "OPENROUTER_API_KEY",
                "deepseek": "DEEPSEEK_API_KEY",
                "groq": "GROQ_API_KEY",
            }
            url_map = {
                "openai": "https://api.openai.com/v1/chat/completions",
                "xai": "https://api.x.ai/v1/chat/completions",
                "openrouter": "https://openrouter.ai/api/v1/chat/completions",
                "deepseek": "https://api.deepseek.com/v1/chat/completions",
                "groq": "https://api.groq.com/openai/v1/chat/completions",
            }
            api_key = (os.environ.get(env_map[prov]) or "").strip()
            if not api_key:
                raise RuntimeError(f"Missing {env_map[prov]}")
            api_model = model[5:] if prov == "groq" and model.lower().startswith("groq:") else model
            payload: dict = {
                "model": api_model,
                "messages": [{"role": "user", "content": prompt}],
            }
            if prov == "openai":
                payload["max_completion_tokens"] = max_tokens
                payload["temperature"] = temperature
            else:
                payload["max_tokens"] = max_tokens
                payload["temperature"] = temperature
            extra = {"Authorization": f"Bearer {api_key}", "User-Agent": "StatsWire-CanaryEval/1.0"}
            if prov == "openrouter":
                extra["HTTP-Referer"] = "https://statswire.github.io/modelpulse/"
                extra["X-Title"] = "StatsWire ModelPulse Eval"
            data = None
            for attempt in range(3):
                try:
                    data = _post_json(url_map[prov], payload, extra, timeout=timeout)
                    break
                except urllib.error.HTTPError as e_first:
                    err_body = ""
                    try:
                        err_body = e_first.read().decode("utf-8", "replace")
                    except Exception:
                        pass
                    if prov == "openai" and e_first.code == 400 and "temperature" in err_body.lower():
                        payload.pop("temperature", None)
                        continue
                    if prov == "openrouter" and e_first.code == 402 and "can only afford" in err_body.lower():
                        import re as _re
                        m_aff = _re.search(r"can only afford\s+(\d+)", err_body, _re.I)
                        afford = int(m_aff.group(1)) if m_aff else 0
                        if afford >= 400:
                            payload["max_tokens"] = min(max_tokens, max(400, afford - 64))
                            continue
                    if e_first.code == 429 and attempt < 2 and "credit" not in err_body.lower() and "exceeded your current quota" not in err_body.lower():
                        time.sleep(4.0 * (attempt + 1))
                        continue
                    raise
            if data is None:
                raise RuntimeError("No response after retries")
            choice = data["choices"][0]
            if data.get("error") or choice.get("error") or choice.get("finish_reason") == "error":
                raise ValueError("Provider reported a completion error")
            msg = choice["message"]
            text = str(msg.get("content") or "")
            usage = data.get("usage") or {}
            in_tok = int(usage.get("prompt_tokens") or 0)
            out_tok = int(usage.get("completion_tokens") or 0)
            api_cost = usage.get("cost")
        else:
            raise ValueError(f"Unsupported provider: {prov}")

        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if prov == "openrouter" and api_cost is not None:
            try:
                cost = round(float(api_cost), 6)
            except (TypeError, ValueError):
                cost = estimate_cost_usd(model, in_tok, out_tok, input_price_per_1m, output_price_per_1m)
        else:
            cost = estimate_cost_usd(model, in_tok, out_tok, input_price_per_1m, output_price_per_1m)
        trace = {}
        for key in ("model", "modelVersion", "system_fingerprint"):
            value = data.get(key)
            if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,127}", value):
                trace[key] = value
        return CompletionResult(text=text, input_tokens=in_tok, output_tokens=out_tok, latency_ms=lat_ms, cost_usd=cost, trace=trace)

    except urllib.error.HTTPError as e:
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return CompletionResult(text="", input_tokens=0, output_tokens=0, latency_ms=lat_ms, cost_usd=0.0,
                                error=f"HTTP {e.code}", trace={"http_status": str(e.code)})
    except Exception as exc:
        lat_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return CompletionResult(text="", input_tokens=0, output_tokens=0, latency_ms=lat_ms, cost_usd=0.0, error=type(exc).__name__)
