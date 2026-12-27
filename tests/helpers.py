"""Shared helpers for PySecBot tests."""

from pysecbot.memory.session import Session
from pysecbot.runtime import turn


def ask(text, session=None):
    session = session or Session()
    return turn(text, session), session


def converse(messages):
    session = Session()
    result = None
    for message in messages:
        result = turn(message, session)
    return result, session
