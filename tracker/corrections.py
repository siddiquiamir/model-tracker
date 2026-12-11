"""Moderator CLI: inspect delivery receipts and correct an original Discord alert."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from tracker.discord_receipts import read_json, write_json


ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def _lock_log(path):
    with path.open("x"):
        pass
    try:
        yield
    finally:
        path.unlink()


def _edit_message(secret, message_id, content):
    parts = urllib.parse.urlsplit(secret)
    if (parts.scheme != "https" or parts.netloc not in {"discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"}
            or not re.fullmatch(r"/api/(?:v[0-9]+/)?webhooks/[0-9]+/[\w.-]+/?", parts.path)):
        raise ValueError("Invalid Discord webhook.")
    thread_id = urllib.parse.parse_qs(parts.query).get("thread_id", [""])[0]
    query = urllib.parse.urlencode({"thread_id": thread_id}) if thread_id else ""
    url = parts._replace(path=f"{parts.path.rstrip('/')}/messages/{message_id}", query=query, fragment="").geturl()
    payload = {"content": content, "embeds": [], "attachments": [], "allowed_mentions": {"parse": []}}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="PATCH",
                                 headers={"Content-Type": "application/json", "User-Agent": "ModelPulse-Moderator/1.0"})
    with urllib.request.urlopen(req, timeout=20) as response:
        if response.status != 200 or json.loads(response.read()).get("id") != message_id:
            raise ValueError("Unconfirmed edit.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    lookup = commands.add_parser("list", help="find all receipts for a story or evidence ID")
    lookup.add_argument("item_id")
    edit = commands.add_parser("correct", help="replace an original message (preview unless --apply)")
    edit.add_argument("message_id")
    edit.add_argument("--text", required=True, help="public explanation, including what was wrong")
    edit.add_argument("--retract", action="store_true", help="label the original as retracted")
    edit.add_argument("--apply", action="store_true", help="edit Discord and append to the public log")
    args = parser.parse_args(argv)
    try:
        records = read_json(ROOT / "data" / "discord_receipts.json", {})
        if args.command == "list":
            matches = {mid: r for mid, r in records.items()
                       if args.item_id == r["item_id"] or args.item_id in r["evidence_ids"]}
            print(json.dumps(matches, ensure_ascii=False, indent=2))
            return 0 if matches else 1
        message_id = args.message_id
        if not re.fullmatch(r"[0-9]{1,20}", message_id) or message_id not in records:
            print("Unknown message ID; use list to find a retained receipt.", file=sys.stderr)
            return 1
        text = args.text.strip()
        action = "Retraction" if args.retract else "Correction"
        content = f"**{action} from @StatsWire**\n{text}"
        secret = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
        token = urllib.parse.urlsplit(secret).path.rstrip("/").rsplit("/", 1)[-1]
        if not text or len(content.encode("utf-16-le")) // 2 > 2000 or "/webhooks/" in text.lower() or (token and token in text):
            print("Supply nonempty, credential-free public text within Discord's 2000 character limit.", file=sys.stderr)
            return 1
        if not args.apply:
            print(f"Preview for {message_id} (no changes):\n{content}")
            return 0
        if not secret:
            print("Set DISCORD_WEBHOOK_URL from your moderator secret store.", file=sys.stderr)
            return 1
        public = ROOT / "docs" / "data" / "corrections.json"
        lock = public.with_suffix(".lock")
        # Serialize PATCH + log writes by moderators in the same checkout.
        with _lock_log(lock):
            entries = read_json(public, [])
            if not isinstance(entries, list):
                raise ValueError("Invalid correction history.")
            last = next((e for e in reversed(entries) if e["message_id"] == message_id), {})
            if last.get("action") == action and last.get("text") == text:
                print("Already applied and logged.")
                return 0
            _edit_message(secret, message_id, content)
            receipt = records[message_id]
            entries.append({"at": datetime.now(timezone.utc).isoformat(), "action": action, "text": text,
                            "message_id": message_id, "item_id": receipt["item_id"], "evidence_ids": receipt["evidence_ids"]})
            write_json(public, entries)
        print("Edited the original message. Publish docs/data/corrections.json to update the public log.")
        return 0
    except urllib.error.HTTPError as error:
        error.close()
        print(f"Discord refused the edit (HTTP {error.code}); no correction logged.", file=sys.stderr)
    except FileExistsError:
        print("Another correction holds the log lock. See the moderator instructions.", file=sys.stderr)
    except Exception:
        # Never print transport errors, response bodies, or request URLs.
        print("Correction not confirmed locally. Verify Discord and the log before retrying.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
