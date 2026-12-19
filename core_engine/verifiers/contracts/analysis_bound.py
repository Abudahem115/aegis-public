"""One named immutable analysis budget."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AnalysisBound:
    """Bind a canonical budget name to its positive integer value."""

    name: str
    value: int
