"""SecTriageBench harness tests."""

import json
import os
import subprocess
import sys
import unittest

from pysecbot.bench.cases import CASES
from pysecbot.bench.runner import format_markdown, format_table, run_bench


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BenchTests(unittest.TestCase):
    def test_at_least_fifty_cases(self):
        self.assertGreaterEqual(len(CASES), 50)
        ids = [case["id"] for case in CASES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_full_pass_rate(self):
        report = run_bench()
        failed = [item for item in report["results"] if not item["passed"]]
        self.assertEqual(
            failed,
            [],
            msg="failed cases: %s" % json.dumps(failed, indent=2),
        )
        self.assertEqual(report["passed"], report["total"])

    def test_table_and_markdown(self):
        report = run_bench()
        table = format_table(report)
        markdown = format_markdown(report)
        self.assertIn("SecTriageBench", table)
        self.assertIn("Passed", table)
        self.assertIn("| id |", markdown)

    def test_module_entrypoint_json(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-m", "pysecbot.bench", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            cwd=ROOT,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["passed"], payload["total"])
        self.assertGreaterEqual(payload["total"], 50)


if __name__ == "__main__":
    unittest.main()
