"""Copied upstream uncertainty retained by process analysis."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class ProcessExecutionUncertainty:
    """Retain the exact function, span, and unsupported taint fact."""

    function_definition_id: str
    syntax_kind: str
    span: SourceSpan
    reason: str
