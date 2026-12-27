"""Resolve it / that / the previous snippet against session memory."""

import re
from typing import Dict, Optional


_REF_RE = re.compile(
    r"\b(it|that|this|them|those|the previous snippet|the last snippet|"
    r"the snippet|the previous finding|the last finding|the finding|"
    r"the code|that code|this code|the previous code)\b",
    re.I,
)


def mentions_reference(text):
    # type: (str) -> bool
    return bool(_REF_RE.search(text or ""))


def resolve_coreference(text, session):
    # type: (str, object) -> Dict
    """Return resolved code/finding/cwe from memory when the line refers back."""
    result = {
        "has_reference": mentions_reference(text),
        "resolved_code": None,
        "resolved_language": "",
        "resolved_finding": None,
        "resolved_cwe": "",
        "resolved_topic": "",
    }  # type: Dict
    if session is None:
        return result

    last_code = getattr(session, "last_code", None)
    last_language = getattr(session, "last_language", "") or ""
    last_finding = getattr(session, "last_finding", None)
    last_cwe = getattr(session, "last_cwe", "") or ""
    last_topic = getattr(session, "last_topic", "") or ""

    if not result["has_reference"]:
        # Short follow-ups such as "how do I fix it?" still count via "it".
        return result

    if last_code:
        result["resolved_code"] = last_code
        result["resolved_language"] = last_language
    if last_finding:
        result["resolved_finding"] = last_finding
    if last_cwe:
        result["resolved_cwe"] = last_cwe
    if last_topic:
        result["resolved_topic"] = last_topic
    return result


def attach_if_bare_followup(text, session, current_blocks):
    # type: (str, object, list) -> Optional[str]
    """If the user asks about 'it' and pasted no new code, reuse last code."""
    if current_blocks:
        return None
    if session is None:
        return None
    if mentions_reference(text) or (text or "").strip().endswith("?"):
        return getattr(session, "last_code", None)
    return None
