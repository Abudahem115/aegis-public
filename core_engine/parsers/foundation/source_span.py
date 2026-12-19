"""Immutable source-coordinate contract."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """Zero-based, byte-oriented, end-exclusive source range."""

    start_byte: int
    end_byte: int
    start_line: int
    start_column: int
    end_line: int
    end_column: int
