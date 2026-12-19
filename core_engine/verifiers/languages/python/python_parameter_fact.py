"""Copied Python parameter syntax for in-session boundary mapping."""

from dataclasses import dataclass

from ....parsers import SourceSpan
from ...interprocedural import ParameterKind


@dataclass(frozen=True, slots=True)
class PythonParameterFact:
    """Retain only stable parameter facts after the native Tree is released."""

    name: str
    kind: ParameterKind | None
    position: int
    span: SourceSpan
    has_default: bool
    default_is_static_literal: bool
    is_variadic: bool
