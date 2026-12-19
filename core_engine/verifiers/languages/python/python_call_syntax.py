"""Copied Python call arguments for one exact parser call span."""

from dataclasses import dataclass

from ....parsers import SourceSpan
from .python_call_argument_fact import PythonCallArgumentFact


@dataclass(frozen=True, slots=True)
class PythonCallSyntax:
    """Contain caller syntax without leaking a native syntax object."""

    span: SourceSpan
    arguments: tuple[PythonCallArgumentFact, ...]
    unsupported_reasons: tuple[str, ...]
