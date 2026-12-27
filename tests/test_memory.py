"""Session memory and coreference tests."""

import unittest

from tests.helpers import converse


class MemoryTests(unittest.TestCase):
    def test_stack_recorded_and_recalled(self):
        result, session = converse(
            ["We use Python, FastAPI, AWS, and Postgres", "what stack am I using?"]
        )
        self.assertEqual(result.module, "memory_recall")
        self.assertIn("python", session.stack)
        self.assertIn("fastapi", session.stack)
        self.assertIn("aws", session.stack)
        self.assertIn("postgres", session.stack)
        self.assertIn("python", result.reply.lower())

    def test_last_finding_stored(self):
        result, session = converse(
            ["```python\nimport pickle\npickle.loads(blob)\n```"]
        )
        self.assertEqual(session.last_cwe, "CWE-502")
        self.assertTrue(session.last_finding)

    def test_reset_clears_state(self):
        result, session = converse(["We use Python and AWS"])
        session.reset()
        self.assertEqual(session.stack, [])
        self.assertIsNone(session.last_code)

    def test_fix_it_uses_last_cwe(self):
        result, session = converse(
            [
                '```python\nquery = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)\n```',
                "how do I fix it?",
            ]
        )
        self.assertEqual(result.module, "remediation")
        self.assertIn("CWE-89", result.reply)
        self.assertIn("parameter", result.reply.lower())


if __name__ == "__main__":
    unittest.main()
