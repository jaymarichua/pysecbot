"""Hugging Face Space packaging tests."""

import os
import shutil
import tempfile
import unittest

from scripts.build_hf_space import build


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SpaceBuildTests(unittest.TestCase):
    def test_space_readme_frontmatter(self):
        path = os.path.join(ROOT, "hf_space", "README.md")
        with open(path, "r") as handle:
            text = handle.read()
        self.assertTrue(text.startswith("---\n"))
        self.assertIn("title: PySecBot", text)
        self.assertIn("sdk: gradio", text)
        self.assertIn("app_file: app.py", text)
        self.assertIn("license: apache-2.0", text)

    def test_requirements(self):
        path = os.path.join(ROOT, "hf_space", "requirements.txt")
        with open(path, "r") as handle:
            text = handle.read()
        self.assertIn("gradio>=4.0.0", text)

    def test_build_script_packages_standalone_space(self):
        tmp = tempfile.mkdtemp(prefix="pysecbot-space-")
        try:
            output = build(tmp)
            self.assertTrue(os.path.isfile(os.path.join(output, "app.py")))
            self.assertTrue(os.path.isfile(os.path.join(output, "README.md")))
            self.assertTrue(os.path.isfile(os.path.join(output, "requirements.txt")))
            self.assertTrue(os.path.isfile(os.path.join(output, "pysecbot", "runtime.py")))
            self.assertTrue(os.path.isfile(os.path.join(output, "pysecbot", "modules", "arbiter.py")))
            app_path = os.path.join(output, "app.py")
            with open(app_path, "r") as handle:
                app_src = handle.read()
            self.assertIn("from pysecbot.runtime import turn", app_src)
            self.assertIn("Arbiter Trace", app_src)
        finally:
            shutil.rmtree(tmp)

    def test_app_source_has_presets(self):
        path = os.path.join(ROOT, "hf_space", "app.py")
        with open(path, "r") as handle:
            text = handle.read()
        self.assertIn("SQLi snippet", text)
        self.assertIn("AWS IAM PassRole JSON", text)
        self.assertIn("Agentic tool-taint", text)
        self.assertIn("Multi-turn follow-up", text)
        self.assertIn("Arbiter Trace", text)
        self.assertIn("_append_history", text)


if __name__ == "__main__":
    unittest.main()
