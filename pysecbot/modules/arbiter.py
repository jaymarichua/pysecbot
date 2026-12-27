"""Rank candidate replies and keep the full competing trace."""

from typing import Iterable, List, Tuple

from pysecbot.types import CandidateReply


def rank(candidates):
    # type: (Iterable[CandidateReply]) -> Tuple[CandidateReply, List[dict]]
    items = [item for item in candidates if item is not None]
    if not items:
        raise ValueError("arbiter requires at least one candidate")
    ordered = sorted(items, key=lambda item: (-float(item.score), item.module))
    trace = []
    for index, item in enumerate(ordered):
        trace.append(
            {
                "rank": index + 1,
                "module": item.module,
                "score": item.score,
                "text": item.text,
                "metadata": dict(item.metadata),
                "winner": index == 0,
            }
        )
    return ordered[0], trace
