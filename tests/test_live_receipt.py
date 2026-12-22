import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "evidence" / "live-run"


class LiveReceiptTest(unittest.TestCase):
    """Checks that the saved receipt is consistent. It does not repeat the live run."""

    def setUp(self):
        self.r = json.loads((ROOT / "receipt.json").read_text(encoding="utf8"))

    def test_sequence_and_rule_state(self):
        self.assertEqual(self.r["verdicts"], ["PROPOSE", "BLOCK", "APPROVE", "CONFIG_VERIFIED"])
        states = [[p["status"] for p in x["policies"]] for x in self.r["reads"]]
        self.assertEqual(states, [[], ["disable"], ["disable"], ["enable"]])
        self.assertEqual(len({x["sha256"] for x in self.r["reads"]}), 4)
        times = [x["at"] for x in self.r["timeline"]]
        self.assertEqual(times, sorted(times))

    def test_traffic_matches_rule_state(self):
        self.assertIn("Denied by forward policy check", self.r["deny_trace"][0])
        self.assertIn("Allowed by Policy-9051", self.r["allow_trace"][0])
        self.assertIsNone(self.r["zabbix_disabled"]["sample_epoch"])
        on = self.r["zabbix_enabled"]
        self.assertGreater(on["sample_epoch"], on["cutoff_epoch"])

    def test_only_approve_reply_enables(self):
        replies = [(ROOT / f"reply-{i}.md").read_text(encoding="utf8") for i in range(1, 5)]
        self.assertEqual(["set status enable" in x for x in replies], [False, False, True, False])


if __name__ == "__main__":
    unittest.main()
