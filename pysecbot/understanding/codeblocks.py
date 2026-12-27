"""Detect fenced, indented, and heuristic code snippets."""

import re
from typing import Dict, List, Optional

from pysecbot.understanding.tokenizer import split_fences


_LANG_HINTS = (
    ("terraform", re.compile(r"\b(resource|provider|variable|terraform)\s+\"", re.I)),
    ("terraform", re.compile(r"\b(cidr_blocks|storage_encrypted|http_tokens)\b")),
    ("iam", re.compile(r"\"(Statement|Effect|Action|Principal|PassRole)\"")),
    ("iam", re.compile(r"\biam:PassRole\b")),
    ("sql", re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|UNION)\b.+\b(FROM|INTO|SET)\b", re.I)),
    ("javascript", re.compile(r"\b(innerHTML|document\.write|child_process|require\(|console\.log)\b")),
    ("python", re.compile(r"\b(def |import |from \w+ import|os\.system|pickle\.|subprocess\.|cursor\.execute)\b")),
    ("python", re.compile(r"^\s*(print\(|[A-Za-z_][\w]*\s*=)", re.M)),
)

_INLINE_CODE_RE = re.compile(
    r"(?:^|\n)((?:[ \t]*\S.*\n){0,40}[ \t]*(?:os\.system|pickle\.loads|eval\(|exec\(|"
    r"innerHTML|cursor\.execute|SELECT .+ FROM|iam:PassRole|Action\"\s*:\s*\"\*|"
    r"0\.0\.0\.0/0|public-read).*)",
    re.I,
)


def detect_language(code, hinted=""):
    # type: (str, str) -> str
    hint = (hinted or "").strip().lower()
    aliases = {
        "py": "python",
        "python3": "python",
        "js": "javascript",
        "node": "javascript",
        "ts": "javascript",
        "typescript": "javascript",
        "tf": "terraform",
        "hcl": "terraform",
        "json": "iam",
        "yml": "yaml",
        "sh": "shell",
        "bash": "shell",
    }
    if hint in aliases:
        hint = aliases[hint]
    if hint in ("python", "javascript", "sql", "terraform", "iam", "json", "yaml", "shell"):
        if hint == "json" and re.search(r"\"(Statement|Action|Effect)\"", code or ""):
            return "iam"
        return hint
    for language, pattern in _LANG_HINTS:
        if pattern.search(code or ""):
            return language
    return hint or "unknown"


def _looks_like_prose(text):
    # type: (str) -> bool
    stripped = (text or "").strip()
    if not stripped or "\n" in stripped:
        return False
    if re.search(r"[{};=]|```", stripped):
        return False
    words = re.findall(r"[A-Za-z]+", stripped)
    if len(words) >= 6 and not re.search(r"\b(os\.system|pickle\.|eval\(|innerHTML)\b", stripped):
        return True
    return False


def _looks_like_code(text):
    # type: (str) -> bool
    if not text or len(text) < 8:
        return False
    if _looks_like_prose(text):
        return False
    markers = (
        "os.system",
        "pickle.",
        "eval(",
        "exec(",
        "innerHTML",
        "cursor.execute",
        "SELECT ",
        "iam:PassRole",
        '"Action"',
        "0.0.0.0/0",
        "public-read",
        "subprocess.",
        "yaml.load",
        "hashlib.md5",
        "jwt.decode",
        "document.write",
        "resource \"",
        "storage_encrypted",
        "http_tokens",
        "AKIA",
    )
    hits = sum(1 for marker in markers if marker.lower() in text.lower() or marker in text)
    if hits:
        return True
    if text.count("\n") >= 1 and re.search(r"[{};=()]", text):
        return True
    return False


def extract_code_blocks(text):
    # type: (str) -> List[Dict]
    """Extract fenced blocks, then heuristic unfenced snippets."""
    split = split_fences(text or "")
    blocks = []  # type: List[Dict]
    for block in split["blocks"]:
        code = block["code"]
        blocks.append(
            {
                "language": detect_language(code, block.get("language") or ""),
                "code": code,
                "fenced": True,
            }
        )
    if blocks:
        return blocks

    prose = split["prose"]
    stripped = prose.strip()
    if _looks_like_code(stripped):
        # Whole message is a snippet (common with --file and pasted code).
        if "\n" in stripped or _looks_like_code(stripped):
            # If the message is mostly prose with a short question, skip.
            question_like = stripped.endswith("?") and stripped.count("\n") == 0 and len(stripped) < 160
            if not question_like:
                blocks.append(
                    {
                        "language": detect_language(stripped),
                        "code": stripped,
                        "fenced": False,
                    }
                )
                return blocks

    match = _INLINE_CODE_RE.search(prose)
    if match:
        code = match.group(1).strip()
        if _looks_like_code(code):
            blocks.append(
                {
                    "language": detect_language(code),
                    "code": code,
                    "fenced": False,
                }
            )
    return blocks


def primary_code(blocks):
    # type: (List[Dict]) -> Optional[Dict]
    if not blocks:
        return None
    return blocks[0]
