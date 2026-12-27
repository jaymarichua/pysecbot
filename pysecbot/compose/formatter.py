"""Grounded reply formatting."""

from typing import List, Optional

from pysecbot.types import Finding


def format_findings(findings, language="", resolved=False, session=None):
    # type: (List[Finding], str, bool, Optional[object]) -> str
    if not findings:
        return "No findings."
    prefix = "Re-triage of the previous snippet. " if resolved else ""
    parts = [prefix + "Found %d issue(s) in the %s snippet." % (len(findings), language or "provided")]
    for index, finding in enumerate(findings, 1):
        parts.append(
            "%d. %s (%s, %s). Evidence: %s. Remediation: %s"
            % (
                index,
                finding.title,
                finding.cwe,
                finding.severity,
                finding.evidence,
                finding.remediation,
            )
        )
    if session is not None and getattr(session, "stack_summary", None) and session.stack_summary():
        parts.append("Session stack: %s." % session.stack_summary())
    return " ".join(parts)


def fallback_text(understood):
    mentioned = (understood or {}).get("entities", {}).get("cves_mentioned") or []
    extra = ""
    if mentioned:
        extra = (
            " A CVE id was mentioned (%s). PySecBot does not look up CVE records "
            "and will not invent CVE details."
            % ", ".join(mentioned)
        )
    return (
        "This question is outside the rules PySecBot covers. "
        "Covered areas: CWE lookup, snippet triage for Python, JavaScript, SQL, "
        "Terraform and IAM JSON, AWS/GCP/Kubernetes misconfigurations, and "
        "agentic or LLM tool security. Paste a snippet or name a CWE, service, "
        "or finding. PySecBot does not invent CVE numbers or citations."
        + extra
    )
