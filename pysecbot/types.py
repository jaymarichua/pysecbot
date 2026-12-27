"""Shared data types for candidates, findings, and turn results."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    """One deterministic scanner hit."""

    rule_id: str
    cwe: str
    title: str
    severity: str
    evidence: str
    remediation: str
    language: str = ""

    def as_dict(self):
        return {
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "language": self.language,
        }


@dataclass
class CandidateReply:
    """A scored proposal from one specialist module."""

    module: str
    score: float
    text: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self):
        return {
            "module": self.module,
            "score": self.score,
            "text": self.text,
            "metadata": dict(self.metadata),
        }


@dataclass
class TurnResult:
    """The arbiter's decision for one user turn."""

    reply: str
    module: str
    score: float
    trace: List[Dict[str, Any]]
    latency_ms: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    understood: Optional[Dict[str, Any]] = None

    def as_dict(self):
        return {
            "reply": self.reply,
            "module": self.module,
            "score": self.score,
            "trace": list(self.trace),
            "latency_ms": self.latency_ms,
            "metadata": dict(self.metadata),
        }
