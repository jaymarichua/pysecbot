"""Classify the user intent from normalized text and extracted entities."""

import re
from typing import Dict, List


GREETINGS = (
    "hello",
    "hi",
    "hey",
    "good morning",
    "good afternoon",
    "good evening",
    "howdy",
)

HELP_PHRASES = (
    "help",
    "what can you do",
    "what do you cover",
    "how do you work",
    "capabilities",
    "supported",
)

REMEDIATE_PHRASES = (
    "how do i fix",
    "how to fix",
    "how do we fix",
    "remediate",
    "remediation",
    "mitigate",
    "mitigation",
    "patch this",
    "fix it",
    "fix that",
    "how should i fix",
    "what is the fix",
)

THREAT_PHRASES = (
    "threat model",
    "threat-model",
    "attack surface",
    "stride",
    "what could go wrong",
)

RECALL_PHRASES = (
    "what stack",
    "what did i",
    "what did we",
    "remember",
    "my stack",
    "our stack",
    "what am i using",
    "what are we using",
    "previous finding",
    "last finding",
    "what was the finding",
)

STACK_PHRASES = (
    "we use",
    "i use",
    "our stack",
    "my stack is",
    "stack is",
    "we run",
    "built with",
    "running on",
)


def _contains_any(text, phrases):
    # type: (str, tuple) -> bool
    for phrase in phrases:
        if phrase in text:
            return True
    return False


def classify_intent(normalized, entities, has_code, resolved_reference):
    # type: (str, Dict, bool, bool) -> str
    text = normalized or ""
    stripped = text.strip()
    if not stripped:
        return "empty"

    if stripped in GREETINGS or any(stripped.startswith(g + " ") or stripped == g for g in GREETINGS):
        if not has_code and not entities.get("cwes"):
            return "greet"

    if _contains_any(stripped, HELP_PHRASES) and not has_code:
        return "help"

    if _contains_any(stripped, RECALL_PHRASES):
        return "recall"

    if _contains_any(stripped, THREAT_PHRASES):
        return "threat_model"

    if _contains_any(stripped, REMEDIATE_PHRASES) or (
        resolved_reference and re.search(r"\b(fix|patch|remediat|mitigat)", stripped)
    ):
        return "remediate"

    if has_code or resolved_reference:
        return "triage_code"

    if entities.get("cwes"):
        return "lookup_cwe"

    if _contains_any(stripped, STACK_PHRASES):
        return "stack_update"

    agentic_markers = (
        "prompt injection",
        "tool output",
        "tool-output",
        "mcp",
        "agent",
        "llm",
        "rag",
        "exfil",
        "sandbox",
        "jailbreak",
    )
    if any(re.search(r"\b%s\b" % re.escape(marker), stripped) for marker in agentic_markers):
        return "agentic"

    cloud_markers = (
        "identity access management",
        "passrole",
        "pass role",
        "s3",
        "bucket",
        "security group",
        "imds",
        "instance metadata",
        "terraform",
        "kubernetes",
        "kms",
        "rds",
        "0.0.0.0/0",
        "privilege escalation",
        "storage_encrypted",
    )
    if any(marker in stripped for marker in cloud_markers):
        return "cloud"

    if re.search(r"\b(cwe|vulnerab|injection|xss|ssrf)\b", stripped):
        return "lookup_cwe"

    return "unknown"


def is_followup(normalized):
    # type: (str) -> bool
    text = (normalized or "").strip()
    if text in ("it", "that", "this", "and?", "why?", "how?"):
        return True
    return bool(re.match(r"^(is|does|can|how|what about|fix|and)\b", text))
