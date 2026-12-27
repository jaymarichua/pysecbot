"""Look up a CWE by id, name, or alias."""

from pysecbot.knowledge.cwes import lookup_cwe, resolve_cwe_id
from pysecbot.types import CandidateReply


def _format(entry):
    return (
        "%s: %s. %s Impact: %s Remediation: %s"
        % (entry["id"], entry["name"], entry["summary"], entry["impact"], entry["remediation"])
    )


def propose(understood, session):
    entities = understood.get("entities") or {}
    cwes = list(entities.get("cwes") or [])
    intent = understood.get("intent")
    normalized = understood.get("normalized") or ""

    entry = None
    if cwes:
        entry = lookup_cwe(cwes[0])
    if entry is None:
        # Try the whole normalized line for alias lookup.
        for token in (understood.get("tokens") or []):
            resolved = resolve_cwe_id(token)
            if resolved:
                entry = lookup_cwe(resolved)
                break
    if entry is None:
        entry = lookup_cwe(normalized)

    if entry is None:
        return None

    score = 7000
    if intent == "lookup_cwe":
        score = 7400
    if intent == "triage_code" and understood.get("has_code"):
        score = 4800
    if intent == "remediate":
        score = 5200
    if understood.get("has_code") and intent != "lookup_cwe":
        score = min(score, 5000)

    return CandidateReply(
        module="cwe_lookup",
        score=score,
        text=_format(entry),
        metadata={"cwe": entry["id"], "topic": entry["id"]},
    )
