"""Understanding engine tests."""

import unittest

from pysecbot.memory.session import Session
from pysecbot.understanding import understand
from pysecbot.understanding.codeblocks import extract_code_blocks
from pysecbot.understanding.coreference import mentions_reference
from pysecbot.understanding.entities import extract_entities
from pysecbot.understanding.normalizer import normalize_text
from pysecbot.understanding.tokenizer import tokenize


class TokenizerTests(unittest.TestCase):
    def test_tokenize_keeps_cwe_ids(self):
        tokens = tokenize("What is CWE-89?")
        self.assertIn("cwe-89", tokens)

    def test_fenced_block_extracted(self):
        text = "check this\n```python\nprint(1)\n```"
        blocks = extract_code_blocks(text)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["language"], "python")
        self.assertIn("print(1)", blocks[0]["code"])


class NormalizerTests(unittest.TestCase):
    def test_typo_and_slang(self):
        text = normalize_text("sql injecton and sqli")
        self.assertIn("sql injection", text)

    def test_xss_slang(self):
        self.assertIn("cross site scripting", normalize_text("xss"))


class EntityTests(unittest.TestCase):
    def test_stack_entities(self):
        entities = extract_entities("We use Python, FastAPI, AWS, and Postgres")
        self.assertIn("python", entities["languages"])
        self.assertIn("fastapi", entities["frameworks"])
        self.assertIn("aws", entities["services"])
        self.assertIn("postgres", entities["services"])

    def test_cwe_id(self):
        entities = extract_entities("Please explain CWE-79")
        self.assertIn("CWE-79", entities["cwes"])


class CoreferenceTests(unittest.TestCase):
    def test_previous_snippet_phrase(self):
        self.assertTrue(mentions_reference("is the previous snippet dangerous?"))

    def test_resolves_last_code(self):
        session = Session()
        first = understand("```python\nos.system(x)\n```", session)
        session.observe_user("```python\nos.system(x)\n```", first)
        second = understand("is the previous snippet dangerous?", session)
        self.assertTrue(second["has_code"])
        self.assertTrue(second["code_blocks"][0].get("resolved"))
        self.assertIn("os.system", second["code_blocks"][0]["code"])


class IntentTests(unittest.TestCase):
    def test_greeting(self):
        reading = understand("hello")
        self.assertEqual(reading["intent"], "greet")

    def test_lookup(self):
        reading = understand("What is CWE-89?")
        self.assertEqual(reading["intent"], "lookup_cwe")

    def test_triage(self):
        reading = understand("```python\nos.system(x)\n```")
        self.assertEqual(reading["intent"], "triage_code")


if __name__ == "__main__":
    unittest.main()
