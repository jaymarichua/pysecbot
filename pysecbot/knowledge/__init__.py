"""Structured AppSec, cloud, and agentic-security tables."""

from pysecbot.knowledge.agentic import AGENTIC_TOPICS, lookup_agentic
from pysecbot.knowledge.cloud import CLOUD_TOPICS, lookup_cloud
from pysecbot.knowledge.cwes import CWES, lookup_cwe, resolve_cwe_id
from pysecbot.knowledge.remediations import REMEDIATIONS, remediation_for

__all__ = [
    "AGENTIC_TOPICS",
    "CLOUD_TOPICS",
    "CWES",
    "REMEDIATIONS",
    "lookup_agentic",
    "lookup_cloud",
    "lookup_cwe",
    "remediation_for",
    "resolve_cwe_id",
]
