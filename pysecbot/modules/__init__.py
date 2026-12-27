"""Specialist rule modules."""

from pysecbot.modules.agentic_security import propose as propose_agentic
from pysecbot.modules.cloud_iam import propose as propose_cloud
from pysecbot.modules.code_triage import propose as propose_code
from pysecbot.modules.cwe_lookup import propose as propose_cwe
from pysecbot.modules.fallback import propose as propose_fallback
from pysecbot.modules.greeting_help import propose as propose_greeting
from pysecbot.modules.memory_recall import propose as propose_memory
from pysecbot.modules.remediation import propose as propose_remediation
from pysecbot.modules.threat_model import propose as propose_threat

PROPOSERS = (
    propose_code,
    propose_cloud,
    propose_agentic,
    propose_cwe,
    propose_remediation,
    propose_threat,
    propose_memory,
    propose_greeting,
    propose_fallback,
)

__all__ = ["PROPOSERS"]
