"""Tests of the scoring-rule check: ``python -m unittest test_rules`` (DecBench venv for the last)."""

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import rules

GOOD = {name: rules.PUBLISHED[name] for name in rules.REVISIONS}


class Rules(unittest.TestCase):
    def test_only_the_published_pair_passes(self):
        self.assertEqual(rules.differences(GOOD), [])
        self.assertEqual(len(rules.differences({**GOOD, "decbench": "a8819ed4"})), 1)
        self.assertEqual(len(rules.differences({"decbench": "x", "rust_joern": "unknown"})), 2)
        # An edited checkout is not the revision it was made from.
        self.assertTrue(rules.differences({**GOOD, "decbench": GOOD["decbench"] + "+edited"}))

    def test_an_evaluation_that_does_not_say_is_refused(self):
        self.assertTrue(rules.differences(None))
        with self.assertRaises(SystemExit):
            rules.refuse(rules.differences(None), None)

    def test_a_reason_lets_it_through_and_is_printed(self):
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            rules.refuse(["a is b, not c"], "a trial")
            rules.refuse([], None)
        self.assertEqual(shown.getvalue(), "NOT THE PUBLISHED RULES (a trial): a is b, not c\n")

    def test_other_published_results_are_noticed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "function_results.json"
            path.write_text("{}")
            self.assertEqual(len(rules.published_differences("sample-set", path)), 1)

    @unittest.skipUnless(importlib.util.find_spec("decbench"), "needs the DecBench venv")
    def test_score_refuses_evaluations_under_different_rules(self):
        import score

        with tempfile.TemporaryDirectory() as folder:
            published = Path(folder) / "published.json"
            published.write_text("{}")
            paths = []
            for name, used in (("a", GOOD), ("b", {**GOOD, "decbench": "a8819ed4"})):
                paths.append(Path(folder) / f"{name}.json")
                paths[-1].write_text(json.dumps({"rules": used, "rows": {}}))
            argv = ["score.py", "--published", str(published)]
            argv += [word for path in paths for word in ("--zword", str(path))]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(
                rules, "published_differences", return_value=[]
            ):
                with self.assertRaises(SystemExit) as stopped:
                    score.main()
            self.assertIn("b.json: decbench is a8819ed4", str(stopped.exception))


if __name__ == "__main__":
    unittest.main()
