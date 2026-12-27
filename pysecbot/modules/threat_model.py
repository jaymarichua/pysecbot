"""STRIDE-style threat model from the stated or remembered stack."""

from pysecbot.types import CandidateReply


def propose(understood, session):
    intent = understood.get("intent")
    if intent != "threat_model":
        return None

    entities = understood.get("entities") or {}
    stack = []
    if session is not None:
        stack.extend(session.stack)
    for item in (entities.get("languages") or []) + (entities.get("frameworks") or []) + (
        entities.get("services") or []
    ):
        token = item.replace("aws-", "").replace("gcp-", "")
        if token not in stack:
            stack.append(token)

    label = ", ".join(stack) if stack else "the described system"
    lines = [
        "Threat model for %s (STRIDE, rule-based, not a full review):" % label,
        "Spoofing: verify authentication on every sensitive route; pin JWT algorithms and reject alg=none (CWE-287, CWE-347).",
        "Tampering: parameterize SQL (CWE-89); sign or avoid deserializing untrusted objects (CWE-502).",
        "Repudiation: log authentication and admin actions with actor identity.",
        "Information disclosure: encode HTML output (CWE-79); block path traversal (CWE-22); keep secrets out of source (CWE-798).",
        "Denial of service: bound request size and parser depth, including XML (CWE-611).",
        "Elevation of privilege: avoid IAM Action * and unscoped iam:PassRole; keep security groups off 0.0.0.0/0.",
    ]
    if "aws" in stack or any(item.startswith("aws") for item in stack):
        lines.append(
            "AWS notes: require IMDSv2, enable S3 Block Public Access, encrypt RDS, and scope instance roles."
        )
    if "fastapi" in stack or "flask" in stack or "django" in stack:
        lines.append(
            "Web framework notes: keep template auto-escape on, enable CSRF protection for cookie sessions, and validate outbound URLs (CWE-918)."
        )
    if "postgres" in stack or "mysql" in stack:
        lines.append("Database notes: use least-privilege DB users and TLS to the database.")
    lines.append("This list is limited to topics PySecBot has rules for.")

    return CandidateReply(
        module="threat_model",
        score=8000,
        text=" ".join(lines),
        metadata={"topic": "threat_model", "stack": stack},
    )
