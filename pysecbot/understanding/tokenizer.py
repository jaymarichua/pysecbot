"""Tokenize user text while preserving fenced code blocks."""

import re
from typing import Dict, List


_FENCE_RE = re.compile(r"```([A-Za-z0-9_+-]*)\n?(.*?)```", re.DOTALL)
_WORD_RE = re.compile(r"[A-Za-z0-9_.:/-]+")


def split_fences(text):
    # type: (str) -> Dict
    """Return prose with fences replaced by placeholders, plus extracted blocks."""
    blocks = []  # type: List[Dict]
    if not text:
        return {"prose": "", "blocks": blocks}

    def _replace(match):
        lang = (match.group(1) or "").strip().lower()
        body = match.group(2)
        if body.endswith("\n"):
            body = body[:-1]
        blocks.append({"language": lang, "code": body, "fenced": True})
        return " CODEBLOCK%d " % (len(blocks) - 1)

    prose = _FENCE_RE.sub(_replace, text)
    return {"prose": prose, "blocks": blocks}


def tokenize(text):
    # type: (str) -> List[str]
    if not text:
        return []
    return [match.group(0).lower() for match in _WORD_RE.finditer(text)]
