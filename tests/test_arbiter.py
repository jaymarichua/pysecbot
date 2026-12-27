"""Arbiter ranking tests."""

import unittest

from pysecbot.modules.arbiter import rank
from pysecbot.types import CandidateReply
from tests.helpers import ask


class ArbiterTests(unittest.TestCase):
    def test_highest_score_wins(self):
        winner, trace = rank(
            [
                CandidateReply("low", 10, "a"),
                CandidateReply("high", 90, "b"),
                CandidateReply("mid", 50, "c"),
            ]
        )
        self.assertEqual(winner.module, "high")
        self.assertEqual(len(trace), 3)
        self.assertTrue(trace[0]["winner"])
        self.assertEqual(trace[1]["module"], "mid")

    def test_tie_breaks_on_module_name(self):
        winner, _trace = rank(
            [
                CandidateReply("zeta", 10, "z"),
                CandidateReply("alpha", 10, "a"),
            ]
        )
        self.assertEqual(winner.module, "alpha")

    def test_runtime_trace_includes_fallback(self):
        result, _session = ask("What is CWE-89?")
        modules = [item["module"] for item in result.trace]
        self.assertIn("cwe_lookup", modules)
        self.assertIn("fallback", modules)
        self.assertEqual(result.trace[0]["module"], result.module)


if __name__ == "__main__":
    unittest.main()
