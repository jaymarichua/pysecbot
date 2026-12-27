"""Remediation snippets keyed by CWE or topic id."""

from typing import Dict, Optional

from pysecbot.knowledge.agentic import AGENTIC_TOPICS
from pysecbot.knowledge.cloud import CLOUD_TOPICS
from pysecbot.knowledge.cwes import CWES, resolve_cwe_id


REMEDIATIONS = {}  # type: Dict[str, str]


def _fill():
    if REMEDIATIONS:
        return
    for cwe_id, entry in CWES.items():
        REMEDIATIONS[cwe_id] = entry["remediation"]
    for topic in CLOUD_TOPICS.values():
        REMEDIATIONS[topic["id"]] = topic["remediation"]
    for topic in AGENTIC_TOPICS.values():
        REMEDIATIONS[topic["id"]] = topic["remediation"]


def remediation_for(key):
    # type: (str) -> Optional[str]
    _fill()
    if not key:
        return None
    if key in REMEDIATIONS:
        return REMEDIATIONS[key]
    cwe_id = resolve_cwe_id(key)
    if cwe_id:
        return REMEDIATIONS.get(cwe_id)
    return None
