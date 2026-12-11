# Correct a ModelPulse Discord alert

Only moderators holding the **original alert webhook** can edit its message. The scanner records Discord's acknowledged message IDs and evidence IDs in `data/discord_receipts.json`; it does not store webhook URLs or tokens. Legacy messages without receipts cannot be targeted by this tool. Search the channel and issue a clearly labeled manual correction for those.

The scanner requests an acknowledgement per alert. A later batch failure does not resend acknowledged messages. If Discord accepted a POST but its acknowledgement never reached the tracker, delivery is ambiguous; a retry can produce a duplicate. Inspect the channel when investigating a transport outage.

1. Use an up-to-date checkout. Coordinate with other moderators so that only one checkout applies changes at a time. Find **all** messages for the affected story or evidence, including updates:
   ```
   python -m tracker.corrections list story-example
   ```
2. Choose a returned message ID. Preview without credentials; no network or disk writes occur:
   ```
   python -m tracker.corrections correct 123456789012345678 --retract --text "We retract this alert. The identifier appeared in a third-party PR, not the vendor catalog."
   ```
3. Inject `DISCORD_WEBHOOK_URL` from your moderator secret manager into the process environment. Never pass it on the command line, print it, or put it in correction text or files. For a message posted to a thread, retain the original webhook's `thread_id` query parameter. Repeat the preview command with `--apply`. Omit `--retract` for a correction rather than a retraction.
4. Verify the **original** message now displays the explanation with the incorrect embed and attachment removed. Each confirmed edit appends a row to `docs/data/corrections.json`. Repeating the same latest edit is a no-op. If a timeout or disk error interrupts confirmation, inspect Discord and the log; replay the same command to converge without posting another message. After a crash, remove `docs/data/corrections.lock` only after verifying no moderator process owns it. A 404 may indicate a deleted message, wrong thread, or wrong webhook.
5. Review and publish **only the intended log change** through the usual repository review/deployment process. Verify the [public correction history](https://statswire.github.io/modelpulse/corrections.html). The CLI does not push, deploy, suppress scanner evidence, or correct external reposts.
