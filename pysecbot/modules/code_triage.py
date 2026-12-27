"""Triage pasted Python, JavaScript, SQL, Terraform, and IAM snippets."""

from pysecbot.compose.formatter import format_findings
from pysecbot.evolution.config import get_active_genome
from pysecbot.modules.scanner import scan_blocks
from pysecbot.types import CandidateReply


SEVERITY_BONUS = {"critical": 40, "high": 25, "medium": 10, "low": 5}


def _severity_bonus():
    genome = get_active_genome()
    bonus = genome.get("severity_bonus") or SEVERITY_BONUS
    return bonus


def propose(understood, session):
    blocks = understood.get("code_blocks") or []
    if not blocks:
        return None
    if understood.get("intent") == "recall":
        return None
    findings = scan_blocks(blocks)
    language = blocks[0].get("language") or "unknown"
    resolved = bool(blocks[0].get("resolved"))
    intent = understood.get("intent")

    if findings:
        top = findings[0]
        score = 8600 + _severity_bonus().get(top.severity, 0) + min(len(findings), 5) * 5
        if intent == "remediate":
            score -= 400  # let remediation speak when the user asked for a fix
        text = format_findings(findings, language=language, resolved=resolved, session=session)
        return CandidateReply(
            module="code_triage",
            score=score,
            text=text,
            metadata={
                "cwe": top.cwe,
                "findings": [item.as_dict() for item in findings],
                "language": language,
                "resolved": resolved,
            },
        )

    # Clean snippet: still answer, but below specialist Q&A.
    score = 4200
    if intent == "triage_code":
        score = 5100
    text = (
        "No rule in the PySecBot scanner matched this %s snippet. "
        "The scanner covers SQL injection, XSS, command injection, path traversal, "
        "SSRF, unsafe deserialization, hard-coded secrets, JWT verification, XXE, "
        "CSRF exemptions, weak hashes, IAM wildcards, PassRole, public storage, "
        "open security groups, IMDSv1, and unencrypted databases. "
        "Absence of a match is not a proof of safety."
        % language
    )
    return CandidateReply(
        module="code_triage",
        score=score,
        text=text,
        metadata={"cwe": "", "findings": [], "language": language, "clean": True},
    )
