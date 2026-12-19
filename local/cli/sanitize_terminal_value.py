"""Recursively sanitize strings contained in presentation data."""

from typing import Any, cast

from .sanitize_terminal_text import sanitize_terminal_text


def sanitize_terminal_value(value: object) -> Any:
    """Copy supported containers while escaping every contained string."""

    if isinstance(value, str):
        return sanitize_terminal_text(value)
    if isinstance(value, dict):
        mapping = cast(dict[object, object], value)
        return {key: sanitize_terminal_value(item) for key, item in mapping.items()}
    if isinstance(value, list):
        items = cast(list[object], value)
        return [sanitize_terminal_value(item) for item in items]
    if isinstance(value, tuple):
        items = cast(tuple[object, ...], value)
        return tuple(sanitize_terminal_value(item) for item in items)
    return value
