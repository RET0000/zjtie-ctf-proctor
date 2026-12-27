"""Small trace oracles. No executable, server, or network required."""
import gzip
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from live_trace import summarize


class LiveTraceTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.run_info = SimpleNamespace(
            args=SimpleNamespace(output=root / "result.json"), root=root,
            pubs={0: {"id": "session-a"}, 1: {"id": "session-b"}},
            viewer_ids={"a": ("normal", 0), "b": ("normal", 1), "c": ("slow", 0)},
            count=Counter(sent=2, received=1, shot=1), outstanding={(0, 100): 0})
        self.records = [
            "100000 shot session-a 1", "102000 permit session-a 1", "103000 persist session-a 1",
            "105000 file session-a 1", "113000 saved session-a 1", "114000 ack session-a 1",
            "114100 live session-a 100", "114200 live session-b 100",
            "114300 write b 100", "114310 write c 100", "114400 replaced a 100",
            "114800 sent b 100", "144310 sent c 100",
        ]

    def analyze(self, records):
        (self.run_info.root / "live-trace.tsv").write_text("\n".join(records), encoding="ascii")
        checks, missing = {}, [dict(candidate=0, ts=100)]
        result = summarize(self.run_info, missing, checks, list)
        return result, missing[0], checks

    def test_same_stamps_and_slow_copy_are_independent(self):
        # Events from different threads need not arrive in timestamp order.
        for records in (self.records, reversed(self.records)):
            result, lost, checks = self.analyze(records)
            self.assertEqual(checks, {})
            self.assertEqual(lost["server"], "replaced")
            self.assertEqual(lost["after_ack_ms"], .1)
            self.assertFalse(lost["prior_write_active"])
            for name, value in {"first_archive": 14, "permit_wait": 2, "db": 8,
                                "normal_write": .5, "slow_write": 30}.items():
                self.assertEqual(result["ms"][name], [value])
            with gzip.open(self.run_info.root / result["file"], "rt") as f:
                self.assertNotIn("session-a", f.read())

    def test_missing_events_wrong_identity_and_overrun_fail_checks(self):
        for event, key in [("permit", "publisher_permit"), ("sent b", "normal_sent"),
                           ("write b", "unmatched"), ("replaced", "unmatched")]:
            _, _, checks = self.analyze([r for r in self.records if event not in r])
            self.assertIn("trace_" + key, checks)
        _, _, checks = self.analyze(self.records + ["0 overrun - 5"])
        self.assertEqual(checks["trace_overrun"], [0, 5])
        _, _, checks = self.analyze([r.replace("sent b", "sent a") for r in self.records])
        self.assertIn("trace_unmatched", checks)
        _, _, checks = self.analyze([r.replace("114000 ack", "112000 ack") for r in self.records])
        self.assertIn("trace_incomplete_archives", checks)

    def test_previous_write_can_start_after_read_and_overlap_replacement(self):
        self.run_info.count.update(sent=1, received=1)
        for start in (114000, 114200, 114500):
            _, lost, checks = self.analyze(self.records + [
                "99000 live session-a 99", f"{start} write a 99", "114600 sent a 99"])
            self.assertEqual(checks, {})
            self.assertEqual(lost["prior_write_active"], start <= 114100)
            self.assertEqual(lost["prior_write_overlap"], start < 114400)


if __name__ == "__main__":
    unittest.main()
