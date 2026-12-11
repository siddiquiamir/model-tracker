"""Durable, token-free delivery records shared by the scanner and moderator CLI."""

import json
from pathlib import Path


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(path.suffix + ".new")
    pending.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    pending.replace(path)


def record_delivery(path, message_id, item, marks, delivered_at):
    records = read_json(path, {})
    records[message_id] = {
        "item_id": item["id"],
        "evidence_ids": list(item.get("card_ids", [item["id"]])),
        "marks": sorted(marks),
        "delivered_at": delivered_at,
    }
    if item.get("artifact_sha256"):
        records[message_id]["artifact_sha256"] = item["artifact_sha256"]
    write_json(path, records)
