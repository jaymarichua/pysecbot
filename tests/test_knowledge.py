"""Knowledge table coverage."""

import unittest

from pysecbot.knowledge.agentic import AGENTIC_TOPICS
from pysecbot.knowledge.cloud import CLOUD_TOPICS
from pysecbot.knowledge.cwes import CWES, lookup_cwe, resolve_cwe_id


REQUIRED_CWES = (
    "CWE-89",
    "CWE-79",
    "CWE-78",
    "CWE-22",
    "CWE-918",
    "CWE-502",
    "CWE-798",
    "CWE-287",
    "CWE-347",
    "CWE-611",
    "CWE-352",
    "CWE-327",
    "CWE-328",
)


class KnowledgeTests(unittest.TestCase):
    def test_required_cwes_present(self):
        for cwe_id in REQUIRED_CWES:
            self.assertIn(cwe_id, CWES)
            entry = lookup_cwe(cwe_id)
            self.assertTrue(entry["remediation"])

    def test_alias_resolution(self):
        self.assertEqual(resolve_cwe_id("sqli"), "CWE-89")
        self.assertEqual(resolve_cwe_id("xss"), "CWE-79")

    def test_cloud_topics(self):
        for topic_id in (
            "iam_wildcard",
            "iam_passrole",
            "public_s3",
            "imdsv1",
            "open_security_group",
            "unencrypted_storage",
            "terraform_misconfig",
        ):
            self.assertIn(topic_id, CLOUD_TOPICS)

    def test_agentic_topics(self):
        for topic_id in (
            "prompt_injection",
            "indirect_taint",
            "unsandboxed_exec",
            "overprivileged_tools",
            "egress_exfil",
        ):
            self.assertIn(topic_id, AGENTIC_TOPICS)


if __name__ == "__main__":
    unittest.main()
