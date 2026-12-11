import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from tracker import corrections
from tracker.discord_receipts import record_delivery
from tracker.notifiers import send_discord_webhook


class Reply(io.BytesIO):
    status = 200


class DiscordCorrectionTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(corrections, "ROOT", self.root))
        self.secret = "https://discord.com/api/webhooks/100/moderator-secret?thread_id=42"
        stack.enter_context(patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": self.secret}))
        self.output = io.StringIO()
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(contextlib.redirect_stderr(self.output))
        self.public = self.root / "docs" / "data" / "corrections.json"
        self.public.parent.mkdir(parents=True)
        self.receipts = self.root / "data" / "discord_receipts.json"
        record_delivery(self.receipts, "1234", {"id": "story-x", "card_ids": ["ev-new"]}, {"story-x"}, "then")

    def test_preview_edit_replay_and_retraction(self):
        cmd = ["correct", "1234", "--text", "The primary listing was misidentified."]
        with patch("urllib.request.urlopen", side_effect=lambda *a, **k: Reply(b'{"id":"1234"}')) as call:
            self.assertEqual(corrections.main(["list", "ev-new"]), 0)
            self.assertIn('"1234"', self.output.getvalue())
            self.assertEqual(corrections.main(cmd), 0)
            call.assert_not_called()
            self.assertFalse(self.public.exists())
            self.assertEqual(corrections.main(cmd + ["--apply"]), 0)
            self.assertEqual(corrections.main(cmd + ["--apply"]), 0)
            call.assert_called_once()
            req = call.call_args.args[0]
            self.assertEqual(req.full_url, self.secret.replace("?", "/messages/1234?"))
            self.assertEqual(req.method, "PATCH")
            data = json.loads(req.data)
            self.assertEqual((data["embeds"], data["attachments"], data["allowed_mentions"]), ([], [], {"parse": []}))
            self.assertEqual(corrections.main(cmd + ["--retract", "--apply"]), 0)
        entries = json.loads(self.public.read_text())
        self.assertEqual([e["action"] for e in entries], ["Correction", "Retraction"])
        self.assertEqual(entries[1]["evidence_ids"], ["ev-new"])
        self.assertNotIn("moderator-secret", self.output.getvalue() + self.public.read_text() + self.receipts.read_text())

    def test_failed_edit_and_credential_in_text_do_not_leak_or_publish(self):
        with patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError(self.secret, 404, self.secret, {}, None)) as call:
            self.assertEqual(corrections.main(["correct", "1234", "--text", "moderator-secret", "--apply"]), 1)
            self.assertEqual(corrections.main(["correct", "1234", "--text", "Withdrawn", "--apply"]), 1)
            call.assert_called_once()
        self.assertFalse(self.public.exists())
        self.assertNotIn("moderator-secret", self.output.getvalue())
        self.assertIn("404", self.output.getvalue())

    def test_text_fallback_partial_acknowledgements_are_independent(self):
        replies = [Reply(b'{"id":"123"}'), OSError(self.secret), Reply(b'{"id":null}'), Reply(b'{"id":"456"}')]
        with patch("urllib.request.urlopen", side_effect=replies) as call, patch("tracker.notifiers.time.sleep"):
            result = send_discord_webhook([{"id": x} for x in "abcd"], embed_builder=lambda *a, **k: {}, attach_card=False)
        self.assertEqual(result, {"a": "123", "d": "456"})
        self.assertEqual(call.call_count, 4)
        self.assertNotIn("moderator-secret", self.output.getvalue())
