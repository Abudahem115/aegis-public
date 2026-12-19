"""Strict enum encoder for the internal canonical tracking digest."""

from enum import Enum


def tracking_enum_value(value: object) -> object:
    """No repr/string fallback: unsupported identity fields must fail explicitly."""

    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Unsupported tracking identity field: {type(value).__name__}")
