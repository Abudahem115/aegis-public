"""Copied Python assignment coordinates for taint analysis."""

from dataclasses import dataclass

from ....parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class PythonTaintAssignment:
    """One local-value transfer with an optional target read."""

    target_span: SourceSpan
    value_span: SourceSpan
    reads_target: bool
