"""Unit tests for 4-state build model lifecycle tracking (NEW / REMOVED / RETURNED / UNCHANGED)."""

from __future__ import annotations

import re
import struct
import unittest
from unittest.mock import patch

from tracker.scanners import HighAlphaLeakChannelsScanner


def _make_fake_bun_elf(payload: bytes) -> bytes:
    shstr = b"\x00.shstrtab\x00.bun\x00"
    bun_off = 4096
    shstr_off = bun_off + len(payload)
    sh_off = shstr_off + len(shstr)
    head = bytearray(64)
    head[0:4] = b"\x7fELF"
    struct.pack_into("<Q", head, 40, sh_off)
    struct.pack_into("<HHH", head, 58, 64, 3, 1)
    sec0 = bytes(64)
    sec1 = bytearray(64)
    struct.pack_into("<I", sec1, 0, 1)  # .shstrtab
    struct.pack_into("<QQ", sec1, 24, shstr_off, len(shstr))
    sec2 = bytearray(64)
    struct.pack_into("<I", sec2, 0, 11)  # .bun
    struct.pack_into("<QQ", sec2, 24, bun_off, len(payload))
    pad = bytes(bun_off - 64)
    return bytes(head) + pad + payload + shstr + sec0 + bytes(sec1) + bytes(sec2)


class _FakeRangeResp:
    def __init__(self, data: bytes, start: int, end: int, total: int):
        self._data = data
        self.status = 206
        self.headers = {
            "Content-Range": f"bytes {start}-{end}/{total}",
            "Last-Modified": "Fri, 11 Dec 2026 04:00:00 GMT",
        }

    def read(self, n: int = -1) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestBuildModelLifecycle(unittest.TestCase):
    def test_classifier_distinguishes_all_four_events(self) -> None:
        res = HighAlphaLeakChannelsScanner._classify_build_model_transitions(
            curr_models=["gpt-6.2-astra", "gpt-marigold", "gpt-6.3-astra"],
            prev_current=["gpt-6.2-astra", "gpt-saffron"],
            seen_models=["gpt-6.2-astra", "gpt-marigold", "gpt-saffron"],
        )
        self.assertEqual(res["NEW"], ["gpt-6.3-astra"])
        self.assertEqual(res["REMOVED"], ["gpt-saffron"])
        self.assertEqual(res["RETURNED"], ["gpt-marigold"])
        self.assertEqual(res["UNCHANGED"], ["gpt-6.2-astra"])

    def test_classifier_legacy_migration_and_positive_control(self) -> None:
        # Legacy migration (prev_current=None) does not fire bogus REMOVED or RETURNED
        mig = HighAlphaLeakChannelsScanner._classify_build_model_transitions(
            curr_models=["gpt-6.2-astra"],
            prev_current=None,
            seen_models=["gpt-6.2-astra", "gpt-marigold", "gpt-saffron"],
        )
        self.assertEqual(mig["NEW"], [])
        self.assertEqual(mig["REMOVED"], [])
        self.assertEqual(mig["RETURNED"], [])
        self.assertEqual(mig["UNCHANGED"], ["gpt-6.2-astra"])

        # Failed positive control suppresses REMOVED
        pc_fail = HighAlphaLeakChannelsScanner._classify_build_model_transitions(
            curr_models=["gpt-6.2-astra"],
            prev_current=["gpt-6.2-astra", "gpt-marigold", "gpt-saffron", "gemini-4-neon"],
            seen_models=["gpt-6.2-astra", "gpt-marigold", "gpt-saffron", "gemini-4-neon"],
            positive_control_ok=False,
        )
        self.assertEqual(pc_fail["REMOVED"], [])

    def test_amp_cli_full_four_event_lifecycle(self) -> None:
        scanner = HighAlphaLeakChannelsScanner()
        known_canon = {"gpt6astra", "gpt6cyber", "gemini4neon"}
        baselines: dict = {
            "amp_cli": {
                "version": "v1",
                "models": ["gpt-6-astra", "gpt-6-cyber", "gemini-4-neon"],
            }
        }

        def run_build(ver: str, payload: bytes):
            elf = _make_fake_bun_elf(payload)

            def fake_urlopen(req, timeout=30):
                m = re.match(r"bytes=(\d+)-(\d+)", req.get_header("Range"))
                s, e = int(m.group(1)), int(m.group(2))
                return _FakeRangeResp(elf[s : e + 1], s, e, len(elf))

            with (
                patch("tracker.scanners._http_get_text", return_value=f"{ver}\n"),
                patch("urllib.request.urlopen", side_effect=fake_urlopen),
            ):
                return scanner._scan_amp_cli(baselines, known_canon)

        # v2: First-ever NEW discovery of gpt-marigold and gpt-saffron
        cards2, ch2 = run_build("v2", b"gpt-6-astra gpt-6-cyber gemini-4-neon gpt-marigold gpt-saffron")
        self.assertTrue(ch2)
        self.assertEqual(len(cards2), 1)
        self.assertEqual(cards2[0]["model_event"], "NEW")
        self.assertEqual(sorted(m["id"] for m in cards2[0]["models"]), ["gpt-marigold", "gpt-saffron"])
        self.assertNotIn("models", baselines["amp_cli"])
        self.assertIn("gpt-marigold", baselines["amp_cli"]["current_models"])
        self.assertIn("gpt-marigold", baselines["amp_cli"]["seen_models"])

        # v3: Both codenames REMOVED from live binary
        cards3, ch3 = run_build("v3", b"gpt-6-astra gpt-6-cyber gemini-4-neon")
        self.assertTrue(ch3)
        self.assertEqual(len(cards3), 1)
        self.assertEqual(cards3[0]["model_event"], "REMOVED")
        self.assertTrue(cards3[0].get("skip_discord"))
        self.assertEqual(sorted(m["id"] for m in cards3[0]["models"]), ["gpt-marigold", "gpt-saffron"])
        self.assertNotIn("gpt-marigold", baselines["amp_cli"]["current_models"])
        self.assertIn("gpt-marigold", baselines["amp_cli"]["seen_models"])
        self.assertEqual(baselines["amp_cli"]["removed_models"], ["gpt-marigold", "gpt-saffron"])

        # v4: UNCHANGED build emits 0 cards
        cards4, ch4 = run_build("v4", b"gpt-6-astra gpt-6-cyber gemini-4-neon")
        self.assertTrue(ch4)
        self.assertEqual(cards4, [])
        self.assertEqual(baselines["amp_cli"]["last_transition"]["unchanged_count"], 3)

        # v5: gpt-marigold RETURNS (classified as RETURNED, NOT NEW!)
        cards5, ch5 = run_build("v5", b"gpt-6-astra gpt-6-cyber gemini-4-neon gpt-marigold")
        self.assertTrue(ch5)
        self.assertEqual(len(cards5), 1)
        self.assertEqual(cards5[0]["model_event"], "RETURNED")
        self.assertFalse(cards5[0].get("skip_discord", False))
        self.assertEqual([m["id"] for m in cards5[0]["models"]], ["gpt-marigold"])
        self.assertIn("gpt-marigold", baselines["amp_cli"]["current_models"])
        self.assertEqual(baselines["amp_cli"]["removed_models"], ["gpt-saffron"])


if __name__ == "__main__":
    unittest.main()
