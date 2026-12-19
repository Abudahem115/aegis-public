"""Supported shapes of the subprocess args value."""

from enum import StrEnum


class ProcessArgumentsShape(StrEnum):
    """Conservatively established command representation."""

    TEXT = "text"
    SEQUENCE = "sequence"
    UNKNOWN = "unknown"
