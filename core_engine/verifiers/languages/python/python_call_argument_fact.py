"""Copied Python caller argument syntax."""

from dataclasses import dataclass

from ....parsers import SourceSpan
from ...interprocedural import CallArgumentKind


@dataclass(frozen=True, slots=True)
class PythonCallArgumentFact:
    """Retain one explicit non-expanded caller value."""

    kind: CallArgumentKind
    position: int | None
    name: str | None
    span: SourceSpan
