"""Greetings, help, and capability listing."""

import random

from pysecbot.knowledge.cwes import all_cwe_ids
from pysecbot.types import CandidateReply


GREETINGS = (
    "PySecBot ready. Paste a snippet, name a CWE, or ask about IAM, cloud misconfig, or agent tool security.",
    "Hello. PySecBot triages AppSec and cloud findings with rules only. Ask about a CWE or paste code.",
    "PySecBot ready. Covered topics include injection, XSS, SSRF, IAM PassRole, public buckets, and prompt injection.",
)

HELP_TEXT = (
    "PySecBot is a rule-based AppSec and cloud-security triage bot. "
    "It covers CWE lookup (%s), Python/JavaScript/SQL/Terraform/IAM snippet scanning, "
    "AWS IAM wildcards and PassRole, public S3, IMDSv1, open security groups, "
    "unencrypted RDS, and agentic issues: prompt injection, tool-output taint, "
    "unsandboxed execution, over-privileged MCP tokens, and egress exfiltration. "
    "Commands: /reset, /trace, /help, /exit. "
    "It does not invent CVE numbers and it does not claim coverage outside these rules."
    % ", ".join(all_cwe_ids())
)


def propose(understood, session):
    intent = understood.get("intent")
    if intent == "greet":
        text = random.choice(GREETINGS)
        return CandidateReply(module="greeting_help", score=2000, text=text, metadata={"kind": "greet"})
    if intent == "help":
        return CandidateReply(module="greeting_help", score=3000, text=HELP_TEXT, metadata={"kind": "help"})
    if intent == "empty":
        return CandidateReply(
            module="greeting_help",
            score=500,
            text="Send a question, a CWE id, or a code snippet.",
            metadata={"kind": "empty"},
        )
    return None
