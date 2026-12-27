"""Agentic and LLM security specialist."""

import re

from pysecbot.knowledge.agentic import AGENTIC_TOPICS, lookup_agentic
from pysecbot.types import CandidateReply


def _format(topic):
    return (
        "%s. %s Impact: %s Remediation: %s"
        % (topic["name"], topic["summary"], topic["impact"], topic["remediation"])
    )


def propose(understood, session):
    normalized = understood.get("normalized") or ""
    raw = understood.get("raw") or ""
    intent = understood.get("intent")
    topic = lookup_agentic(normalized) or lookup_agentic(raw)

    # Broader agent markers if no alias hit.
    if topic is None:
        markers = ("prompt injection", "mcp", "tool output", "llm agent", "exfil")
        blob = normalized + " " + raw.lower()
        if intent != "agentic" and not any(marker in blob for marker in markers):
            if not re.search(r"\brag\b", blob):
                return None
        if "tool" in blob and ("taint" in blob or "output" in blob or "retriev" in blob or "document" in blob):
            topic = AGENTIC_TOPICS["indirect_taint"]
        elif "mcp" in blob or "token" in blob and "tool" in blob:
            topic = AGENTIC_TOPICS["overprivileged_tools"]
        elif "sandbox" in blob or "shell" in blob:
            topic = AGENTIC_TOPICS["unsandboxed_exec"]
        elif "exfil" in blob or "egress" in blob:
            topic = AGENTIC_TOPICS["egress_exfil"]
        elif intent == "agentic" or "prompt injection" in blob or "inject" in blob:
            topic = AGENTIC_TOPICS["prompt_injection"]
        else:
            return None

    score = 7600 if intent == "agentic" else 7100
    if intent == "remediate":
        score = 5400
    if understood.get("has_code") and intent == "triage_code":
        score = 4500

    return CandidateReply(
        module="agentic_security",
        score=score,
        text=_format(topic),
        metadata={"topic": topic["id"], "cwe": ""},
    )
