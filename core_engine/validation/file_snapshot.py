"""Immutable file snapshot returned by the validation boundary."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FileSnapshot:
    """Parser input captured from one validated open file handle."""

    path: str
    content: bytes
    size_bytes: int
    non_empty_line_count: int
    sha256: str
