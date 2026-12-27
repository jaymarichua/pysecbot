"""Multi-turn session state."""

from typing import Any, Dict, List, Optional


STACK_KEYS = (
    "python",
    "javascript",
    "fastapi",
    "flask",
    "django",
    "express",
    "aws",
    "gcp",
    "azure",
    "kubernetes",
    "postgres",
    "mysql",
    "redis",
    "terraform",
)


class Session(object):
    """Conversation memory: stack, last snippet, last finding, history."""

    def __init__(self):
        self.history = []  # type: List[Dict[str, Any]]
        self.stack = []  # type: List[str]
        self.last_code = None  # type: Optional[str]
        self.last_language = ""
        self.last_finding = None  # type: Optional[Dict[str, Any]]
        self.last_findings = []  # type: List[Dict[str, Any]]
        self.last_cwe = ""
        self.last_topic = ""
        self.last_module = ""
        self.last_reply = ""
        self.turn_index = 0

    def reset(self):
        self.__init__()

    def observe_user(self, text, understood):
        entities = (understood or {}).get("entities") or {}
        for item in (
            list(entities.get("languages") or [])
            + list(entities.get("frameworks") or [])
            + list(entities.get("services") or [])
        ):
            token = item.replace("aws-", "").replace("gcp-", "")
            if token not in self.stack:
                self.stack.append(token)
        for key in STACK_KEYS:
            if key in ((understood or {}).get("normalized") or "") and key not in self.stack:
                # Only record stack items when the user is describing their environment
                # or the token is an explicit entity hit.
                if key in (entities.get("languages") or []) or key in (
                    entities.get("frameworks") or []
                ) or any(key in svc for svc in (entities.get("services") or [])):
                    if key not in self.stack:
                        self.stack.append(key)

        blocks = (understood or {}).get("code_blocks") or []
        fresh = [block for block in blocks if not block.get("resolved")]
        if fresh:
            self.last_code = fresh[0].get("code")
            self.last_language = fresh[0].get("language") or ""

        cwes = entities.get("cwes") or []
        if cwes:
            self.last_cwe = cwes[0]

        self.history.append({"role": "user", "text": text, "intent": (understood or {}).get("intent")})
        self.turn_index += 1

    def observe_bot(self, result):
        metadata = getattr(result, "metadata", None) or {}
        findings = metadata.get("findings") or []
        if findings:
            self.last_findings = findings
            self.last_finding = findings[0]
            cwe = findings[0].get("cwe")
            if cwe:
                self.last_cwe = cwe
        if metadata.get("cwe"):
            self.last_cwe = metadata["cwe"]
        if metadata.get("topic"):
            self.last_topic = metadata["topic"]
        self.last_module = getattr(result, "module", "") or ""
        self.last_reply = getattr(result, "reply", "") or ""
        self.history.append(
            {
                "role": "bot",
                "text": self.last_reply,
                "module": self.last_module,
            }
        )

    def stack_summary(self):
        if not self.stack:
            return ""
        return ", ".join(self.stack)

    def snapshot(self):
        return {
            "stack": list(self.stack),
            "last_code": self.last_code,
            "last_language": self.last_language,
            "last_cwe": self.last_cwe,
            "last_topic": self.last_topic,
            "last_finding": self.last_finding,
            "turn_index": self.turn_index,
        }
