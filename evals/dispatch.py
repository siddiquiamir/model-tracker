"""Translate workflow input data into validated canary arguments (never shell source)."""

import os
import re

from .run import main


def dispatch_args(models, provider, drift):
    model_ids = [entry.strip(" ") for entry in models.split(",")]
    if not 1 <= len(model_ids) <= 8 or any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", m)
        or ".." in m or "//" in m or m.endswith(("/", ":"))
        for m in model_ids
    ) or len(set(model_ids)) != len(model_ids):
        raise ValueError("Supply 1–8 distinct, comma-separated model IDs (maximum 128 characters each)")
    if provider not in ("", "google", "openai", "anthropic", "xai", "openrouter", "groq"):
        raise ValueError("Unsupported provider override")
    if drift not in ("true", "false"):
        raise ValueError("drift_check must be true or false")
    args = [arg for m in model_ids for arg in ("--model", m)]
    if provider:
        args += ["--provider", provider]
    if drift == "true":
        args += ["--drift-check", "--drift-card", "canary_drift_card.png"]
    return args + ["--workers", "2", "--delay", "0.5", "--card", "canary_eval_card.png"]


if __name__ == "__main__":
    raise SystemExit(main(dispatch_args(os.environ["MODELS"], os.environ["PROVIDER"], os.environ["DRIFT_CHECK"])))
