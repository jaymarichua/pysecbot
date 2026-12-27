"""Remediation follow-ups grounded in the last finding or named CWE."""

from pysecbot.knowledge.agentic import AGENTIC_TOPICS, lookup_agentic
from pysecbot.knowledge.cloud import lookup_cloud
from pysecbot.knowledge.cwes import lookup_cwe
from pysecbot.knowledge.remediations import remediation_for
from pysecbot.types import CandidateReply


def propose(understood, session):
    intent = understood.get("intent")
    normalized = understood.get("normalized") or ""
    if intent != "remediate" and "fix" not in normalized and "remediat" not in normalized:
        return None

    cwe = ""
    entities = understood.get("entities") or {}
    if entities.get("cwes"):
        cwe = entities["cwes"][0]
    elif session is not None and getattr(session, "last_cwe", ""):
        cwe = session.last_cwe

    text = None
    topic = ""
    if cwe:
        entry = lookup_cwe(cwe)
        remedy = remediation_for(cwe)
        if entry and remedy:
            text = "Remediation for %s (%s): %s" % (entry["id"], entry["name"], remedy)
            topic = entry["id"]
    if text is None and session is not None and getattr(session, "last_finding", None):
        finding = session.last_finding
        text = "Remediation for %s (%s): %s" % (
            finding.get("title"),
            finding.get("cwe"),
            finding.get("remediation") or remediation_for(finding.get("cwe") or "") or "",
        )
        cwe = finding.get("cwe") or cwe
        topic = cwe
    if text is None:
        cloud = lookup_cloud(normalized)
        if cloud is None and session is not None:
            cloud = lookup_cloud(getattr(session, "last_topic", "") or "")
        if cloud:
            text = "Remediation for %s: %s" % (cloud["name"], cloud["remediation"])
            topic = cloud["id"]
            cwe = cloud.get("cwe") or ""
    if text is None:
        agentic = lookup_agentic(normalized)
        if agentic is None and session is not None:
            agentic = AGENTIC_TOPICS.get(getattr(session, "last_topic", "") or "")
        if agentic:
            text = "Remediation for %s: %s" % (agentic["name"], agentic["remediation"])
            topic = agentic["id"]

    if not text:
        return None

    stack = ""
    if session is not None and session.stack_summary():
        stack = " Stack in this session: %s." % session.stack_summary()
        if "python" in session.stack and cwe == "CWE-89":
            stack += " In Python, prefer bound parameters on the DB-API cursor or the ORM query API."
        if "fastapi" in session.stack and cwe == "CWE-89":
            stack += " In FastAPI, keep SQL out of f-strings in path operations."

    return CandidateReply(
        module="remediation",
        score=8450,
        text=text + stack,
        metadata={"cwe": cwe, "topic": topic},
    )
