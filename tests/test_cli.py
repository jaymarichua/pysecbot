"""CLI flags, piping, and --file tests."""

import os
import subprocess
import sys
import tempfile
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(args, stdin=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "pysecbot"] + args,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        cwd=ROOT,
        env=env,
    )


class CliTests(unittest.TestCase):
    def test_prompt_flag(self):
        proc = run_cli(["-p", "What is CWE-89?"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SQL Injection", proc.stdout)

    def test_verbose_reports_module_and_latency(self):
        proc = run_cli(["-v", "-p", "What is CWE-89?"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("cwe_lookup", proc.stderr)
        self.assertIn("ms", proc.stderr)
        self.assertIn("runner-up", proc.stderr)

    def test_seed_accepted(self):
        proc = run_cli(["-s", "7", "-p", "hello"])
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(proc.stdout.strip())

    def test_stdin_pipe(self):
        proc = run_cli([], stdin="What is CWE-79?\nWhat is CWE-22?\n")
        self.assertEqual(proc.returncode, 0)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertIn("Cross-site Scripting", lines[0])
        self.assertIn("Path Traversal", lines[1])

    def test_stdin_pipe_keeps_fenced_snippet_together(self):
        snippet = (
            "Is this vulnerable?\n"
            "```python\n"
            "import os\n"
            "os.system(user_input)\n"
            "```\n"
        )
        proc = run_cli([], stdin=snippet)
        self.assertEqual(proc.returncode, 0)
        replies = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(replies), 1)
        self.assertIn("CWE-78", proc.stdout)

    def test_file_flag(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False)
        try:
            handle.write("import os\nos.system(user_input)\n")
            handle.close()
            proc = run_cli(["--file", handle.name])
            self.assertEqual(proc.returncode, 0)
            self.assertIn("CWE-78", proc.stdout)
        finally:
            os.unlink(handle.name)

    def test_help_flag(self):
        proc = run_cli(["--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--prompt", proc.stdout)
        self.assertIn("--file", proc.stdout)
        self.assertIn("--verbose", proc.stdout)

    def test_missing_file(self):
        proc = run_cli(["--file", "/no/such/pysecbot-file.py"])
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
