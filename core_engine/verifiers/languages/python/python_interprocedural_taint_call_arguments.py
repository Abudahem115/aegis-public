"""Copied raw Python call-argument value spans for M13.2."""

from dataclasses import dataclass

from ....parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class PythonInterproceduralTaintCallArguments:
    """Keep only immutable spans after the Tree-sitter session ends."""

    call_span: SourceSpan
    argument_value_spans: tuple[SourceSpan, ...]
