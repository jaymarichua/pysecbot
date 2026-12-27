"""Honest fallback when no specialist rule matches."""

from pysecbot.compose.formatter import fallback_text
from pysecbot.types import CandidateReply


def propose(understood, session):
    return CandidateReply(
        module="fallback",
        score=100,
        text=fallback_text(understood),
        metadata={"kind": "fallback"},
    )
