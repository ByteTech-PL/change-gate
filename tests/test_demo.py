"""Simulated lab, reviewer answers and the plugin mailbox. No OpenClaw needed."""
import json
from pathlib import Path
import tempfile
import unittest

from changegate import review as r
from changegate.__main__ import STEPS
from changegate.lab import FLOW, PRESETS, Lab
from changegate.reviewer import Reviewer, serve_once


class Demo(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.lab = Lab(self.dir / "lab.json")
        self.lab.reset()
        self.bot = Reviewer(self.lab.read, FLOW)

    def ask(self, text):
        return self.bot.answer(text), self.bot.verdict

    def test_sequence_and_enable_text_only_after_approve(self):
        for preset, question, wanted in STEPS:
            if preset:
                self.lab.paste(PRESETS[preset]())
            reply, verdict = self.ask(question)
            self.assertEqual(verdict, wanted)
            self.assertEqual("set status enable" in reply, wanted == "APPROVE")

    def test_reviewer_never_changes_the_firewall(self):
        before = self.lab.path.read_bytes()
        for _, question, _ in STEPS:
            self.ask(question)
        self.assertEqual(before, self.lab.path.read_bytes())

    def test_existing_rule_is_not_duplicated(self):
        self.lab.paste(PRESETS["existing"]())
        reply, verdict = self.ask(STEPS[0][1])
        self.assertEqual(verdict, "EXISTING_ACCEPT")
        self.assertNotIn("```", reply)

    def test_unplanned_rule_blocks(self):
        self.ask(STEPS[0][1])
        self.lab.paste(PRESETS["existing"]())
        self.lab.paste(PRESETS["stage"]())
        reply, verdict = self.ask("Review it")
        self.assertEqual(verdict, "BLOCK")
        self.assertIn("unplanned change in policy", reply)

    def test_enabled_too_early_blocks(self):
        self.ask(STEPS[0][1])
        self.lab.paste(PRESETS["stage"]())
        self.lab.paste(PRESETS["enable"]())
        self.assertEqual(self.ask("Review it")[1], "BLOCK")

    def test_unknown_cases_give_no_commands(self):
        for text, wanted in (("Review it", "UNKNOWN"), ("The rule is enabled", "UNKNOWN"), ("hello", "HELP"),
                             ("Allow 203.0.113.5 to reach 198.51.100.17", "OUT_OF_SCOPE")):
            reply, verdict = self.ask(text)
            self.assertEqual(verdict, wanted)
            self.assertNotIn("```", reply)
        self.lab.path.write_text("broken")
        self.assertEqual(self.ask(STEPS[0][1])[1], "UNKNOWN")

    def test_bad_paste_changes_nothing(self):
        before = self.lab.path.read_bytes()
        for lines in (["config system global", "end"], r.stage_cli(FLOW)[:-1], ["edit 1"], ["end"]):
            with self.assertRaises(ValueError):
                self.lab.paste(lines)
        self.assertEqual(before, self.lab.path.read_bytes())

    def test_undo_restores_the_start(self):
        before = self.lab.rows()
        self.lab.paste(PRESETS["stage"]())
        self.lab.paste(PRESETS["undo"]())
        self.assertEqual(before, self.lab.rows())

    def test_mailbox(self):
        (self.dir / "a.request").write_text(json.dumps(dict(id="a", text=STEPS[0][1])))
        serve_once(self.dir, self.bot)
        answer = json.loads((self.dir / "a.answer").read_text(encoding="utf8"))
        self.assertEqual(answer["id"], "a")
        self.assertIn("**PROPOSAL**", answer["reply"])


if __name__ == "__main__":
    unittest.main()
