"""Pair a count with a regular English noun in the matching number."""


def count_noun(count: int, noun: str) -> str:
    """Return `1 finding` or `2 findings`; irregular plurals are the caller's."""

    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"
