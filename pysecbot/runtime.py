"""One conversational turn: understand, propose, arbitrate, remember."""

import time

from pysecbot.memory.session import Session
from pysecbot.modules import PROPOSERS
from pysecbot.modules.arbiter import rank
from pysecbot.types import TurnResult
from pysecbot.understanding import understand


def turn(text, session=None):
    # type: (str, Session) -> TurnResult
    if session is None:
        session = Session()
    started = time.perf_counter()
    understood = understand(text, session)
    session.observe_user(text, understood)

    candidates = []
    for proposer in PROPOSERS:
        candidate = proposer(understood, session)
        if candidate is not None:
            candidates.append(candidate)

    winner, trace = rank(candidates)
    latency_ms = (time.perf_counter() - started) * 1000.0
    result = TurnResult(
        reply=winner.text,
        module=winner.module,
        score=winner.score,
        trace=trace,
        latency_ms=latency_ms,
        metadata=dict(winner.metadata),
        understood=understood,
    )
    session.observe_bot(result)
    return result
