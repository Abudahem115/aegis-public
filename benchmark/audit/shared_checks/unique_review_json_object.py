"""Reject ambiguous duplicate JSON keys in review metadata."""

from typing import Any


def unique_review_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Make an object only when every serialized member name is unique."""

    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate review JSON key: {name}")
        result[name] = value
    return result
