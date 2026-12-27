"""Specialist module and scanner tests."""

import unittest

from pysecbot.modules.scanner import scan_snippet
from tests.helpers import ask, converse


class ScannerTests(unittest.TestCase):
    def test_python_sqli_fstring(self):
        findings = scan_snippet(
            'query = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)\n',
            "python",
        )
        self.assertTrue(any(item.cwe == "CWE-89" for item in findings))

    def test_python_os_system(self):
        findings = scan_snippet("import os\nos.system(user_input)\n", "python")
        self.assertTrue(any(item.cwe == "CWE-78" for item in findings))

    def test_js_innerhtml(self):
        findings = scan_snippet("element.innerHTML = userComment;\n", "javascript")
        self.assertTrue(any(item.cwe == "CWE-79" for item in findings))

    def test_iam_passrole(self):
        code = '{"Statement":[{"Effect":"Allow","Action":["iam:PassRole"],"Resource":"*"}]}'
        findings = scan_snippet(code, "iam")
        self.assertTrue(any("PassRole" in item.title or item.rule_id == "iam-passrole-star" for item in findings))

    def test_terraform_public_acl(self):
        findings = scan_snippet('acl = "public-read"\n', "terraform")
        self.assertTrue(any(item.cwe == "CWE-284" for item in findings))

    def test_sql_tautology(self):
        findings = scan_snippet("SELECT * FROM users WHERE name = '' OR 1=1", "sql")
        self.assertTrue(any(item.cwe == "CWE-89" for item in findings))


class ModuleReplyTests(unittest.TestCase):
    def test_cwe_lookup(self):
        result, _session = ask("What is CWE-89?")
        self.assertEqual(result.module, "cwe_lookup")
        self.assertIn("SQL Injection", result.reply)

    def test_code_triage(self):
        result, _session = ask("```python\nos.system(user_input)\n```")
        self.assertEqual(result.module, "code_triage")
        self.assertIn("CWE-78", result.reply)

    def test_cloud_iam(self):
        result, _session = ask("How does iam:PassRole privilege escalation work?")
        self.assertEqual(result.module, "cloud_iam")
        self.assertIn("PassRole", result.reply)

    def test_agentic(self):
        result, _session = ask("What is prompt injection against an LLM agent?")
        self.assertEqual(result.module, "agentic_security")
        self.assertIn("Prompt injection", result.reply)

    def test_remediation(self):
        result, _session = ask("How do I fix CWE-22?")
        self.assertEqual(result.module, "remediation")
        self.assertIn("allow-listed", result.reply)

    def test_threat_model(self):
        result, _session = converse(
            ["We use Python, FastAPI, AWS, and Postgres", "Threat model this stack"]
        )
        self.assertEqual(result.module, "threat_model")
        self.assertIn("STRIDE", result.reply)

    def test_greeting(self):
        result, _session = ask("hello")
        self.assertEqual(result.module, "greeting_help")

    def test_help(self):
        result, _session = ask("help")
        self.assertEqual(result.module, "greeting_help")
        self.assertIn("CWE-89", result.reply)

    def test_fallback_does_not_invent_cve(self):
        result, _session = ask("Tell me about CVE-2024-12345")
        self.assertEqual(result.module, "fallback")
        self.assertIn("will not invent", result.reply)
        self.assertNotIn("CVSS", result.reply)


if __name__ == "__main__":
    unittest.main()
