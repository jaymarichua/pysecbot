"""Recall stack, last finding, or last snippet from session memory."""

from pysecbot.types import CandidateReply


def propose(understood, session):
    if session is None:
        return None
    intent = understood.get("intent")
    normalized = understood.get("normalized") or ""
    if intent != "recall" and "stack" not in normalized and "remember" not in normalized:
        if intent != "stack_update":
            return None

    if intent == "stack_update":
        summary = session.stack_summary()
        if not summary:
            return None
        return CandidateReply(
            module="memory_recall",
            score=7600,
            text="Recorded stack for this session: %s." % summary,
            metadata={"stack": list(session.stack)},
        )

    parts = []
    if "stack" in normalized or "using" in normalized or intent == "recall":
        if session.stack:
            parts.append("Stack recorded in this session: %s." % session.stack_summary())
        elif "stack" in normalized:
            parts.append("No stack has been recorded in this session yet.")
    if "finding" in normalized or "last" in normalized:
        if session.last_finding:
            finding = session.last_finding
            parts.append(
                "Last finding: %s (%s). %s"
                % (finding.get("title"), finding.get("cwe"), finding.get("remediation"))
            )
        elif session.last_cwe:
            parts.append("Last CWE discussed: %s." % session.last_cwe)
    if not parts:
        if session.stack:
            parts.append("Stack recorded in this session: %s." % session.stack_summary())
        if session.last_cwe:
            parts.append("Last CWE discussed: %s." % session.last_cwe)
        if session.last_finding:
            finding = session.last_finding
            parts.append("Last finding: %s (%s)." % (finding.get("title"), finding.get("cwe")))
    if not parts:
        parts.append("This session has no recorded stack or finding yet.")

    return CandidateReply(
        module="memory_recall",
        score=7900,
        text=" ".join(parts),
        metadata={"stack": list(session.stack), "cwe": session.last_cwe},
    )
