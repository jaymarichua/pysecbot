"""Understanding engine: tokenize, normalize, extract, resolve."""

from pysecbot.understanding.codeblocks import extract_code_blocks
from pysecbot.understanding.coreference import resolve_coreference
from pysecbot.understanding.entities import extract_entities
from pysecbot.understanding.intents import classify_intent
from pysecbot.understanding.normalizer import normalize_text
from pysecbot.understanding.tokenizer import split_fences, tokenize


def understand(text, session=None):
    """Return a plain dict describing one user line. Does not answer."""
    raw = text if text is not None else ""
    split = split_fences(raw)
    prose = split["prose"]
    normalized = normalize_text(prose)
    tokens = tokenize(normalized)
    blocks = extract_code_blocks(raw)
    entities = extract_entities(raw + " " + normalized, tokens)
    coref = resolve_coreference(raw, session)

    resolved_code = None
    resolved_language = ""
    if not blocks and coref.get("resolved_code"):
        resolved_code = coref["resolved_code"]
        resolved_language = coref.get("resolved_language") or ""
        blocks = [
            {
                "language": resolved_language or "unknown",
                "code": resolved_code,
                "fenced": False,
                "resolved": True,
            }
        ]

    fresh_code = bool(blocks) and not (blocks and blocks[0].get("resolved"))
    intent = classify_intent(
        normalized,
        entities,
        has_code=fresh_code,
        resolved_reference=bool(coref.get("has_reference") and (coref.get("resolved_code") or coref.get("resolved_cwe"))),
    )
    # If we only have resolved code because of a reference, keep triage/remediate intents.
    if blocks and blocks[0].get("resolved"):
        if intent in ("unknown", "lookup_cwe", "greet"):
            intent = "triage_code"
        if "fix" in normalized or "remediat" in normalized or "mitigat" in normalized:
            intent = "remediate"
        if intent == "recall":
            # Keep the recalled snippet available, but do not reclassify as triage.
            pass

    if not entities.get("cwes") and coref.get("resolved_cwe"):
        entities = dict(entities)
        entities["cwes"] = [coref["resolved_cwe"]]

    return {
        "raw": raw,
        "prose": prose,
        "normalized": normalized,
        "tokens": tokens,
        "code_blocks": blocks,
        "has_code": bool(blocks),
        "entities": entities,
        "intent": intent,
        "coref": coref,
        "resolved_code": resolved_code,
    }
